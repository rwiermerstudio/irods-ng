//! Typed client for the rods-ctrl HTTP API (`/v1/...`).
//!
//! Every authenticated call goes through [`ApiClient`], which adds the session's bearer
//! token and the endpoint prefix, and checks the response with [`check_resp`].

use std::sync::OnceLock;

use anyhow::Result;
use reqwest::{Client, RequestBuilder, Response};
use rods_core::{
    AvuMutationRequest, CompleteUploadRequest, CreateCollectionRequest, CreateGroupRequest,
    CreateResourceRequest, CreateTicketRequest, CreateUserRequest, DelayRuleInfo, ExecRuleRequest,
    ExecRuleResponse, GroupInfo, GroupMemberRequest, InitiateDownloadRequest,
    InitiateDownloadResponse, InitiateUploadRequest, InitiateUploadResponse, ListAclsResponse,
    ListAvusResponse, ListCollectionResponse, LogicalQuotaInfo, ModifyDelayRuleRequest,
    ModifyResourceRequest, ModifySysMetaRequest, ModifyTicketRequest, ModifyUserRequest,
    MovePathRequest, QueryRequest, QueryResponse, RebalanceResponse, RegisterObjectRequest,
    ReplicateRequest, ReplicateResponse, ResourceChildRequest, ResourceInfo,
    ScheduleDelayRuleRequest, ServerVersionInfo, SetAclRequest, SetLogicalQuotaRequest,
    SysMetaInfo, TicketInfo, TrimRequest, TrimResponse, UserInfo,
};
use serde::de::DeserializeOwned;

use crate::session::{check_resp, load_session, SessionFile};

/// Name of the iCommand being run, sent to the server in `x-rods-client`.
pub static INVOKED_CMD: OnceLock<String> = OnceLock::new();

/// HTTP client with the `x-rods-client: rods-cli/<command>` header.
pub fn http_client() -> Client {
    let mut headers = reqwest::header::HeaderMap::new();
    let label = format!(
        "rods-cli/{}",
        INVOKED_CMD.get().map(String::as_str).unwrap_or("cli")
    );
    if let Ok(val) = reqwest::header::HeaderValue::from_str(&label) {
        headers.insert("x-rods-client", val);
    }
    Client::builder()
        .default_headers(headers)
        .build()
        .unwrap_or_else(|_| Client::new())
}

/// Send a request and check its status (see [`check_resp`]).
pub async fn send(req: RequestBuilder) -> Result<Response> {
    check_resp(req.send().await?).await
}

/// Send a request, check its status and decode the JSON body.
pub async fn send_json<T: DeserializeOwned>(req: RequestBuilder) -> Result<T> {
    Ok(send(req).await?.json().await?)
}

/// The logged-in session plus an HTTP client.
pub struct ApiClient {
    http: Client,
    sess: SessionFile,
}

impl ApiClient {
    pub fn new(sess: SessionFile) -> Self {
        Self {
            http: http_client(),
            sess,
        }
    }

    /// Client for the session saved by `iinit`.
    pub fn from_session() -> Result<Self> {
        Ok(Self::new(load_session()?))
    }

    pub fn session(&self) -> &SessionFile {
        &self.sess
    }

    pub fn session_mut(&mut self) -> &mut SessionFile {
        &mut self.sess
    }

    /// The plain HTTP client, for requests to a mover.
    pub fn http(&self) -> &Client {
        &self.http
    }

    fn url(&self, path: &str) -> String {
        format!("{}/v1/{path}", self.sess.endpoint)
    }

    pub fn get(&self, path: &str) -> RequestBuilder {
        self.http.get(self.url(path)).bearer_auth(&self.sess.token)
    }

    pub fn post(&self, path: &str) -> RequestBuilder {
        self.http.post(self.url(path)).bearer_auth(&self.sess.token)
    }

    pub fn patch(&self, path: &str) -> RequestBuilder {
        self.http
            .patch(self.url(path))
            .bearer_auth(&self.sess.token)
    }

    pub fn delete(&self, path: &str) -> RequestBuilder {
        self.http
            .delete(self.url(path))
            .bearer_auth(&self.sess.token)
    }

    // --- Server --------------------------------------------------------------------------

    /// `GET /v1/version` (no authentication).
    pub async fn version(&self) -> Result<ServerVersionInfo> {
        send_json(self.http.get(self.url("version"))).await
    }

    // --- Resources -------------------------------------------------------------------------

    pub async fn list_resources(&self) -> Result<Vec<ResourceInfo>> {
        send_json(self.get("resources")).await
    }

    pub async fn create_resource(&self, req: &CreateResourceRequest) -> Result<ResourceInfo> {
        send_json(self.post("resources").json(req)).await
    }

    pub async fn remove_resource(&self, name: &str) -> Result<()> {
        send(self.delete(&format!("resources/{name}"))).await?;
        Ok(())
    }

    pub async fn modify_resource(
        &self,
        name: &str,
        req: &ModifyResourceRequest,
    ) -> Result<ResourceInfo> {
        send_json(self.patch(&format!("resources/{name}")).json(req)).await
    }

    pub async fn rebalance_resource(&self, name: &str) -> Result<RebalanceResponse> {
        send_json(self.post(&format!("resources/{name}/rebalance"))).await
    }

    pub async fn add_child_resource(&self, req: &ResourceChildRequest) -> Result<()> {
        send(self.post("resources/children").json(req)).await?;
        Ok(())
    }

    pub async fn remove_child_resource(&self, req: &ResourceChildRequest) -> Result<()> {
        send(self.delete("resources/children").json(req)).await?;
        Ok(())
    }

    // --- Users and groups ------------------------------------------------------------------

    pub async fn list_users(&self) -> Result<Vec<UserInfo>> {
        send_json(self.get("users")).await
    }

    pub async fn create_user(&self, req: &CreateUserRequest) -> Result<()> {
        send(self.post("users").json(req)).await?;
        Ok(())
    }

    pub async fn modify_user(&self, name: &str, req: &ModifyUserRequest) -> Result<UserInfo> {
        send_json(self.patch(&format!("users/{name}")).json(req)).await
    }

    pub async fn remove_user(&self, name: &str) -> Result<()> {
        send(self.delete(&format!("users/{name}"))).await?;
        Ok(())
    }

    pub async fn list_groups(&self) -> Result<Vec<GroupInfo>> {
        send_json(self.get("groups")).await
    }

    pub async fn create_group(&self, req: &CreateGroupRequest) -> Result<()> {
        send(self.post("groups").json(req)).await?;
        Ok(())
    }

    pub async fn remove_group(&self, name: &str) -> Result<()> {
        send(self.delete(&format!("groups/{name}"))).await?;
        Ok(())
    }

    pub async fn add_group_member(&self, req: &GroupMemberRequest) -> Result<()> {
        send(self.post("groups/members").json(req)).await?;
        Ok(())
    }

    pub async fn remove_group_member(&self, req: &GroupMemberRequest) -> Result<()> {
        send(self.delete("groups/members").json(req)).await?;
        Ok(())
    }

    // --- Collections -----------------------------------------------------------------------

    pub async fn create_collection(&self, path: &str, parents: bool) -> Result<()> {
        let req = CreateCollectionRequest {
            path: path.to_string(),
            parents,
        };
        send(self.post("collections").json(&req)).await?;
        Ok(())
    }

    /// The unchecked response of `GET /v1/collections/list`, for callers that only look at
    /// the status.
    pub async fn list_collection_raw(&self, path: &str) -> Result<Response> {
        Ok(self
            .get("collections/list")
            .query(&[("path", path)])
            .send()
            .await?)
    }

    pub async fn list_collection(&self, path: &str) -> Result<ListCollectionResponse> {
        send_json(self.get("collections/list").query(&[("path", path)])).await
    }

    /// The listing of the collection `path`, or `None` if it is not an accessible collection.
    pub async fn list_collection_opt(&self, path: &str) -> Option<ListCollectionResponse> {
        let resp = self.list_collection_raw(path).await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let listing: ListCollectionResponse = resp.json().await.ok()?;
        // Some servers answer a data object path with an empty listing of the parent;
        // only accept a listing of exactly this collection.
        (listing.path.trim_end_matches('/') == path.trim_end_matches('/')).then_some(listing)
    }

    // --- Data objects ----------------------------------------------------------------------

    pub async fn initiate_upload(
        &self,
        req: &InitiateUploadRequest,
    ) -> Result<InitiateUploadResponse> {
        send_json(self.post("transfers/upload/initiate").json(req)).await
    }

    pub async fn complete_upload(&self, req: &CompleteUploadRequest) -> Result<()> {
        send(self.post("transfers/upload/complete").json(req)).await?;
        Ok(())
    }

    pub async fn initiate_download(
        &self,
        req: &InitiateDownloadRequest,
    ) -> Result<InitiateDownloadResponse> {
        send_json(self.post("transfers/download/initiate").json(req)).await
    }

    pub async fn delete_object(&self, path: &str, force: bool, unregister: bool) -> Result<()> {
        let flag = |b: bool| if b { "true" } else { "false" };
        send(self.delete("objects").query(&[
            ("path", path),
            ("force", flag(force)),
            ("unregister", flag(unregister)),
        ]))
        .await?;
        Ok(())
    }

    pub async fn move_path(&self, req: &MovePathRequest) -> Result<()> {
        send(self.post("objects/move").json(req)).await?;
        Ok(())
    }

    /// Server-side copy (`POST /v1/objects/copy`). `Ok(false)` when the server does not
    /// have the endpoint (older rods-ctrl).
    pub async fn copy_object(
        &self,
        src: &str,
        dst: &str,
        resource: Option<&str>,
        force: bool,
    ) -> Result<bool> {
        let resp = self
            .post("objects/copy")
            .json(&serde_json::json!({
                "src_path": src,
                "dst_path": dst,
                "resource_name": resource,
                "force": force,
            }))
            .send()
            .await?;
        if matches!(resp.status().as_u16(), 404 | 405)
            && resp
                .headers()
                .get("content-type")
                .is_none_or(|v| !v.to_str().unwrap_or("").contains("json"))
        {
            return Ok(false);
        }
        check_resp(resp).await?;
        Ok(true)
    }

    pub async fn replicate(&self, req: &ReplicateRequest) -> Result<ReplicateResponse> {
        send_json(self.post("objects/replicate").json(req)).await
    }

    pub async fn trim(&self, req: &TrimRequest) -> Result<TrimResponse> {
        send_json(self.post("objects/trim").json(req)).await
    }

    pub async fn register_object(&self, req: &RegisterObjectRequest) -> Result<()> {
        send(self.post("objects/register").json(req)).await?;
        Ok(())
    }

    /// `GET` (status only) or `POST` (start a restore) `/v1/objects/restore`.
    pub async fn restore(
        &self,
        status_only: bool,
        query: &[(&str, String)],
    ) -> Result<serde_json::Value> {
        let req = if status_only {
            self.get("objects/restore")
        } else {
            self.post("objects/restore")
        };
        send_json(req.query(query)).await
    }

    pub async fn sysmeta(&self, path: &str) -> Result<SysMetaInfo> {
        send_json(self.get("objects/sysmeta").query(&[("path", path)])).await
    }

    pub async fn modify_sysmeta(&self, req: &ModifySysMetaRequest) -> Result<()> {
        send(self.patch("objects/sysmeta").json(req)).await?;
        Ok(())
    }

    // --- Metadata, ACLs and queries --------------------------------------------------------

    pub async fn list_avus(&self, target_kind: &str, path: &str) -> Result<ListAvusResponse> {
        send_json(
            self.get("avus")
                .query(&[("target_kind", target_kind), ("path", path)]),
        )
        .await
    }

    pub async fn add_avu(&self, req: &AvuMutationRequest) -> Result<()> {
        send(self.post("avus").json(req)).await?;
        Ok(())
    }

    pub async fn remove_avu(&self, req: &AvuMutationRequest) -> Result<()> {
        send(self.delete("avus").json(req)).await?;
        Ok(())
    }

    pub async fn list_acls(&self, path: &str) -> Result<ListAclsResponse> {
        send_json(self.get("acls").query(&[("path", path)])).await
    }

    pub async fn set_acl(&self, req: &SetAclRequest) -> Result<()> {
        send(self.post("acls").json(req)).await?;
        Ok(())
    }

    pub async fn query(&self, req: &QueryRequest) -> Result<QueryResponse> {
        send_json(self.post("query").json(req)).await
    }

    // --- Rules -----------------------------------------------------------------------------

    pub async fn exec_rule(&self, req: &ExecRuleRequest) -> Result<ExecRuleResponse> {
        send_json(self.post("rules/exec").json(req)).await
    }

    pub async fn schedule_delay_rule(
        &self,
        req: &ScheduleDelayRuleRequest,
    ) -> Result<DelayRuleInfo> {
        send_json(self.post("rules/delay").json(req)).await
    }

    pub async fn list_delay_rules(&self) -> Result<Vec<DelayRuleInfo>> {
        send_json(self.get("rules/delay")).await
    }

    pub async fn modify_delay_rule(
        &self,
        id: &str,
        req: &ModifyDelayRuleRequest,
    ) -> Result<DelayRuleInfo> {
        send_json(self.patch(&format!("rules/delay/{id}")).json(req)).await
    }

    pub async fn delete_delay_rule(&self, id: &str) -> Result<()> {
        send(self.delete(&format!("rules/delay/{id}"))).await?;
        Ok(())
    }

    // --- Tickets and quotas ----------------------------------------------------------------

    pub async fn create_ticket(&self, req: &CreateTicketRequest) -> Result<TicketInfo> {
        send_json(self.post("tickets").json(req)).await
    }

    pub async fn list_tickets(&self) -> Result<Vec<TicketInfo>> {
        send_json(self.get("tickets")).await
    }

    pub async fn modify_ticket(&self, ticket: &str, req: &ModifyTicketRequest) -> Result<()> {
        send(self.patch(&format!("tickets/{ticket}")).json(req)).await?;
        Ok(())
    }

    pub async fn delete_ticket(&self, ticket: &str) -> Result<()> {
        send(self.delete(&format!("tickets/{ticket}"))).await?;
        Ok(())
    }

    pub async fn set_quota(&self, req: &SetLogicalQuotaRequest) -> Result<LogicalQuotaInfo> {
        send_json(self.post("quotas").json(req)).await
    }

    pub async fn remove_quota(&self, path: &str) -> Result<()> {
        send(self.delete("quotas").query(&[("path", path)])).await?;
        Ok(())
    }

    /// All logical quotas, or only the one on `path`.
    pub async fn list_quotas(&self, path: Option<&str>) -> Result<Vec<LogicalQuotaInfo>> {
        let mut req = self.get("quotas");
        if let Some(p) = path {
            req = req.query(&[("path", p)]);
        }
        send_json(req).await
    }
}
