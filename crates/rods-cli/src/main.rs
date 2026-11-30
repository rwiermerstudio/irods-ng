mod session;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use reqwest::Client;
use rods_core::{
    normalize_mover_url, parse_resc_location, AvuItem, AvuMutationRequest, CompleteUploadRequest,
    CreateCollectionRequest, CreateGroupRequest, CreateResourceRequest, CreateTicketRequest,
    CreateUserRequest, DelayRuleInfo, ExecRuleRequest, ExecRuleResponse, FinalizeMoverResponse,
    GroupInfo, GroupMemberRequest, InitiateDownloadRequest, InitiateDownloadResponse,
    InitiateUploadRequest, InitiateUploadResponse, ListAclsResponse, ListAvusResponse,
    ListCollectionResponse, LogicalQuotaInfo, LoginRequest, LoginResponse, ModifyDelayRuleRequest,
    ModifyResourceRequest, ModifySysMetaRequest, ModifyTicketRequest, ModifyUserRequest,
    MovePathRequest, QueryRequest, QueryResponse, RebalanceResponse, RegisterObjectRequest,
    ReplicateRequest, ReplicateResponse, ResourceChildRequest, ResourceInfo,
    ScheduleDelayRuleRequest, ServerVersionInfo, SetAclRequest, SetLogicalQuotaRequest,
    SysMetaInfo, TicketInfo, TrimRequest, TrimResponse, UserInfo,
};
use sha2::{Digest, Sha256};

use crate::session::{
    check_resp, current_collection, env_file_path, home_collection, load_session,
    resolve_logical_path, save_session, session_file_path, versions_compatible, RodsEnv,
    SessionFile, CLIENT_VERSION, IRODS_COMPAT_VERSION,
};

const CHUNK_SIZE: u64 = 16 * 1024 * 1024; // 16 MiB parallel chunks

static INVOKED_CMD: OnceLock<String> = OnceLock::new();

fn http_client() -> Client {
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

async fn cmd_iinit(args: &[String]) -> Result<()> {
    let mut endpoint = std::env::var("RODS_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let mut zone = std::env::var("RODS_ZONE_NAME").unwrap_or_else(|_| "tempZone".into());
    let mut user = std::env::var("RODS_USER_NAME").unwrap_or_else(|_| "rods".into());
    if std::env::var_os("RODS_PASSWORD").is_some() {
        bail!("RODS_PASSWORD is not supported (no secrets in environment variables); use --password-file <0600 file> or type the password at the prompt");
    }
    let mut password: Option<String> = None;

    if let Ok(raw) = fs::read_to_string(env_file_path()) {
        if let Ok(env) = serde_json::from_str::<RodsEnv>(&raw) {
            endpoint = env.irods_endpoint;
            zone = env.irods_zone_name;
            user = env.irods_user_name;
        }
    }

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" if i + 1 < args.len() => {
                endpoint = args[i + 1].clone();
                i += 2;
            }
            "--zone" if i + 1 < args.len() => {
                zone = args[i + 1].clone();
                i += 2;
            }
            "--user" if i + 1 < args.len() => {
                user = args[i + 1].clone();
                i += 2;
            }
            "--password" if i + 1 < args.len() => {
                password = Some(args[i + 1].clone());
                i += 2;
            }
            "--password-file" if i + 1 < args.len() => {
                let pw = rods_core::load_secret_file(std::path::Path::new(&args[i + 1]))?;
                password = Some(pw.to_string());
                i += 2;
            }
            other => bail!("unknown iinit flag: {other}"),
        }
    }

    let pw = match password {
        Some(p) => p,
        None => {
            eprint!("Enter password for {user}#{zone} ({endpoint}): ");
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            line.trim_end_matches(&['\r', '\n'][..]).to_string()
        }
    };

    let client = http_client();
    let resp = check_resp(
        client
            .post(format!("{}/v1/auth/login", endpoint.trim_end_matches('/')))
            .json(&LoginRequest {
                username: user.clone(),
                zone_name: zone.clone(),
                password: pw,
            })
            .send()
            .await?,
    )
    .await?;

    let login: LoginResponse = resp.json().await?;
    let sess = SessionFile {
        endpoint: endpoint.trim_end_matches('/').to_string(),
        zone_name: login.zone_name.clone(),
        username: login.username.clone(),
        token: login.token,
        expires_at: login.expires_at,
        cwd: None,
    };
    save_session(&sess)?;
    println!("Authenticated as {}#{} at {}", sess.username, sess.zone_name, sess.endpoint);
    Ok(())
}

fn cmd_ienv() -> Result<()> {
    let sess = load_session()?;
    println!("rods_ng_version - 0.1.0");
    println!("irods_endpoint - {}", sess.endpoint);
    println!("irods_zone_name - {}", sess.zone_name);
    println!("irods_user_name - {}", sess.username);
    println!("irods_cwd - {}", current_collection(&sess));
    println!("irods_session_file - {}", session_file_path().display());
    Ok(())
}

async fn cmd_iadmin(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let client = http_client();
    if args.is_empty() {
        bail!(
            "usage: iadmin <lr|mkresc|rmresc|modresc|addchildtoresc|rmchildfromresc|lu|lg|mkuser|moduser|rmuser|mkgroup|rmgroup|atg|rfg> ..."
        );
    }
    match args[0].as_str() {
        "lr" => {
            let filter = args.get(1).map(|s| s.as_str());
            let resp = check_resp(
                client
                    .get(format!("{}/v1/resources", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?;
            let list: Vec<ResourceInfo> = resp.json().await?;
            let mut matched = false;
            for r in list {
                if let Some(target) = filter {
                    if r.name != target {
                        continue;
                    }
                    matched = true;
                    println!("resc_id: {}", r.resource_id);
                    println!("resc_name: {}", r.name);
                    println!("resc_type_name: {}", r.kind);
                    println!("resc_net: {}", r.mover_url);
                    println!("resc_def_path: {}", r.vault_path);
                    println!("resc_status: {}", r.status);
                    println!(
                        "resc_parent: {}",
                        r.parent_name.as_deref().unwrap_or("")
                    );
                    continue;
                }
                let parent_suffix = match r.parent_name.as_deref() {
                    Some(p) => format!(", parent={p}"),
                    None => String::new(),
                };
                let status_suffix = if r.status != "up" {
                    format!(", status={}", r.status)
                } else {
                    String::new()
                };
                if r.mover_url.is_empty() && r.vault_path.is_empty() {
                    println!("{} ({}{}{})", r.name, r.kind, parent_suffix, status_suffix);
                } else {
                    println!(
                        "{} ({}, {} -> {}{}{})",
                        r.name, r.kind, r.mover_url, r.vault_path, parent_suffix, status_suffix
                    );
                }
            }
            if let Some(target) = filter {
                if !matched {
                    bail!("resource not found: {target}");
                }
            }
        }
        "mkresc" => {
            if args.len() < 3 {
                bail!(
                    "usage: iadmin mkresc <name> <kind> [host[:port]:/vault/path | <mover_url> <vault_path>] [context]"
                );
            }
            let name = args[1].clone();
            let kind = args[2].clone();
            let is_coordinating = matches!(
                kind.to_ascii_lowercase().as_str(),
                "passthru" | "random" | "replication" | "roundrobin" | "deferred" | "load_balanced"
            );
            let (mover_url, vault_path) = if is_coordinating {
                (String::new(), String::new())
            } else if args.len() == 4 {
                // Standard iCommands 4-arg syntax: iadmin mkresc <name> <type> <host[:port]:/vault/path>
                let (m, v) = parse_resc_location(&args[3], "");
                if m.is_empty() || v.is_empty() {
                    bail!(
                        "usage: iadmin mkresc <name> <kind> <host[:port]:/vault/path> [context]\n\
                         or:    iadmin mkresc <name> <kind> <mover_url> <vault_path>"
                    );
                }
                (m, v)
            } else if args.len() >= 5 {
                // Disambiguate:
                // - Stock iCommands 5-arg: mkresc <name> <type> <host:/vault> <context>
                // - Explicit rods-cli 5-arg: mkresc <name> <type> <mover_url> <vault_path>
                let arg3 = &args[3];
                let arg4 = &args[4];
                let looks_like_combined = arg3.contains(":/") && !arg4.starts_with('/');
                if looks_like_combined {
                    parse_resc_location(arg3, arg4)
                } else {
                    (normalize_mover_url(arg3), arg4.clone())
                }
            } else {
                bail!(
                    "usage: iadmin mkresc <name> <kind> <host[:port]:/vault/path> [context]\n\
                     or:    iadmin mkresc <name> <kind> <mover_url> <vault_path>"
                );
            };
            let req = CreateResourceRequest {
                name,
                kind,
                mover_url,
                vault_path,
            };
            let resp = check_resp(
                client
                    .post(format!("{}/v1/resources", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .json(&req)
                    .send()
                    .await?,
            )
            .await?;
            let created: ResourceInfo = resp.json().await?;
            if created.mover_url.is_empty() {
                println!("Created resource '{}' ({})", created.name, created.kind);
            } else {
                println!(
                    "Created resource '{}' ({}) -> {} ({})",
                    created.name, created.kind, created.mover_url, created.vault_path
                );
            }
        }
        "rmresc" => {
            if args.len() < 2 {
                bail!("usage: iadmin rmresc <name>");
            }
            check_resp(
                client
                    .delete(format!("{}/v1/resources/{}", sess.endpoint, args[1]))
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?;
            println!("Removed resource '{}'", args[1]);
        }
        "modresc" => {
            if args.len() >= 3 && args[2].eq_ignore_ascii_case("rebalance") {
                let resp = check_resp(
                    client
                        .post(format!("{}/v1/resources/{}/rebalance", sess.endpoint, args[1]))
                        .bearer_auth(&sess.token)
                        .send()
                        .await?,
                )
                .await?;
                let summary: RebalanceResponse = resp.json().await?;
                println!(
                    "Rebalanced '{}': replicated={}, failed={}",
                    summary.resource_name, summary.replicated, summary.failed
                );
                for err in summary.errors {
                    eprintln!("  error: {err}");
                }
                return Ok(());
            }
            if args.len() < 4 {
                bail!("usage: iadmin modresc <name> <status|host|mover_url|path|vault_path|type|name|context|rebalance> [value]");
            }
            let resp = check_resp(
                client
                    .patch(format!("{}/v1/resources/{}", sess.endpoint, args[1]))
                    .bearer_auth(&sess.token)
                    .json(&ModifyResourceRequest {
                        field: args[2].clone(),
                        value: args[3].clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;
            let updated: ResourceInfo = resp.json().await?;
            println!(
                "Modified resource '{}' (kind={}, status={}, mover={}, path={})",
                updated.name, updated.kind, updated.status, updated.mover_url, updated.vault_path
            );
        }
        "addchildtoresc" => {
            if args.len() < 3 {
                bail!("usage: iadmin addchildtoresc <parent> <child>");
            }
            check_resp(
                client
                    .post(format!("{}/v1/resources/children", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .json(&ResourceChildRequest {
                        parent_name: args[1].clone(),
                        child_name: args[2].clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;
            println!("Added child '{}' to parent '{}'", args[2], args[1]);
        }
        "rmchildfromresc" => {
            if args.len() < 3 {
                bail!("usage: iadmin rmchildfromresc <parent> <child>");
            }
            check_resp(
                client
                    .delete(format!("{}/v1/resources/children", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .json(&ResourceChildRequest {
                        parent_name: args[1].clone(),
                        child_name: args[2].clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;
            println!("Removed child '{}' from parent '{}'", args[2], args[1]);
        }
        "mkuser" => {
            if args.len() < 3 {
                bail!("usage: iadmin mkuser <username> <password> [user|admin]");
            }
            let kind = args.get(3).cloned().unwrap_or_else(|| "user".into());
            check_resp(
                client
                    .post(format!("{}/v1/users", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .json(&CreateUserRequest {
                        username: args[1].clone(),
                        password: args[2].clone(),
                        kind: kind.clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;
            println!("Created user '{}' ({kind})", args[1]);
        }
        "mkgroup" => {
            if args.len() < 2 {
                bail!("usage: iadmin mkgroup <group_name>");
            }
            check_resp(
                client
                    .post(format!("{}/v1/groups", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .json(&CreateGroupRequest {
                        name: args[1].clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;
            println!("Created group '{}'", args[1]);
        }
        "atg" => {
            if args.len() < 3 {
                bail!("usage: iadmin atg <group_name> <username>");
            }
            check_resp(
                client
                    .post(format!("{}/v1/groups/members", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .json(&GroupMemberRequest {
                        group_name: args[1].clone(),
                        username: args[2].clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;
            println!("Added '{}' to group '{}'", args[2], args[1]);
        }
        "rfg" => {
            if args.len() < 3 {
                bail!("usage: iadmin rfg <group_name> <username>");
            }
            check_resp(
                client
                    .delete(format!("{}/v1/groups/members", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .json(&GroupMemberRequest {
                        group_name: args[1].clone(),
                        username: args[2].clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;
            println!("Removed '{}' from group '{}'", args[2], args[1]);
        }
        "lu" => {
            let filter = args.get(1).map(|s| s.as_str());
            let resp = check_resp(
                client
                    .get(format!("{}/v1/users", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?;
            let users: Vec<UserInfo> = resp.json().await?;
            let mut matched = false;
            for u in users {
                if let Some(target) = filter {
                    if u.name != target {
                        continue;
                    }
                    matched = true;
                    println!("user_id: {}", u.principal_id);
                    println!("user_name: {}#{}", u.name, u.zone);
                    println!(
                        "user_type_name: {}",
                        if u.kind == "admin" { "rodsadmin" } else { "rodsuser" }
                    );
                    continue;
                }
                let role = if u.kind == "admin" {
                    "rodsadmin"
                } else {
                    "rodsuser"
                };
                println!("{}#{} ({role})", u.name, u.zone);
            }
            if let Some(target) = filter {
                if !matched {
                    bail!("user not found: {target}");
                }
            }
        }
        "lg" => {
            let filter = args.get(1).map(|s| s.as_str());
            let resp = check_resp(
                client
                    .get(format!("{}/v1/groups", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?;
            let groups: Vec<GroupInfo> = resp.json().await?;
            let mut matched = false;
            for g in groups {
                if let Some(target) = filter {
                    if g.name != target {
                        continue;
                    }
                    matched = true;
                    for m in g.members {
                        println!("{m}");
                    }
                    continue;
                }
                if g.members.is_empty() {
                    println!("{}", g.name);
                } else {
                    println!("{} ({})", g.name, g.members.join(", "));
                }
            }
            if let Some(target) = filter {
                if !matched {
                    bail!("group not found: {target}");
                }
            }
        }
        "moduser" => {
            if args.len() < 4 {
                bail!("usage: iadmin moduser <username> <password|type> <value>");
            }
            let resp = check_resp(
                client
                    .patch(format!("{}/v1/users/{}", sess.endpoint, args[1]))
                    .bearer_auth(&sess.token)
                    .json(&ModifyUserRequest {
                        field: args[2].clone(),
                        value: args[3].clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;
            let updated: UserInfo = resp.json().await?;
            println!("Modified user '{}#{}' (kind={})", updated.name, updated.zone, updated.kind);
        }
        "rmuser" => {
            if args.len() < 2 {
                bail!("usage: iadmin rmuser <username>");
            }
            check_resp(
                client
                    .delete(format!("{}/v1/users/{}", sess.endpoint, args[1]))
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?;
            println!("Removed user '{}'", args[1]);
        }
        "rmgroup" => {
            if args.len() < 2 {
                bail!("usage: iadmin rmgroup <group_name>");
            }
            check_resp(
                client
                    .delete(format!("{}/v1/groups/{}", sess.endpoint, args[1]))
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?;
            println!("Removed group '{}'", args[1]);
        }
        other => bail!("unsupported iadmin subcommand: {other}"),
    }
    Ok(())
}

async fn cmd_imkdir(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut parents = false;
    let mut paths = Vec::new();
    for a in args {
        if a == "-p" {
            parents = true;
        } else {
            paths.push(a.clone());
        }
    }
    if paths.is_empty() {
        bail!("usage: imkdir [-p] <collection>");
    }
    let client = http_client();
    for p in paths {
        let logical = resolve_logical_path(&p, &sess);
        check_resp(
            client
                .post(format!("{}/v1/collections", sess.endpoint))
                .bearer_auth(&sess.token)
                .json(&CreateCollectionRequest {
                    path: logical,
                    parents,
                })
                .send()
                .await?,
        )
        .await?;
    }
    Ok(())
}

async fn cmd_ils(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut long = false;
    let mut very_long = false;
    let mut show_acls = false;
    let mut target: Option<String> = None;

    for a in args {
        match a.as_str() {
            "-l" => long = true,
            "-L" => {
                long = true;
                very_long = true;
            }
            "-A" => show_acls = true,
            _ => target = Some(a.clone()),
        }
    }
    let path = target
        .map(|t| resolve_logical_path(&t, &sess))
        .unwrap_or_else(|| current_collection(&sess));

    let client = http_client();
    if show_acls {
        let resp: ListAclsResponse = check_resp(
            client
                .get(format!("{}/v1/acls", sess.endpoint))
                .query(&[("path", &path)])
                .bearer_auth(&sess.token)
                .send()
                .await?,
        )
        .await?
        .json()
        .await?;
        println!("{} ({}):", resp.path, resp.target_kind);
        println!("        ACL - owner: {}", resp.owner);
        for a in resp.acls {
            println!(
                "        ACL - {}#{} ({}): {} ({})",
                a.principal_name, a.zone_name, a.principal_kind, a.permission_name, a.permission_level
            );
        }
        if resp.target_kind != "collection" {
            return Ok(());
        }
    }

    let resp = check_resp(
        client
            .get(format!("{}/v1/collections/list", sess.endpoint))
            .query(&[("path", &path)])
            .bearer_auth(&sess.token)
            .send()
            .await?,
    )
    .await?;
    let list: ListCollectionResponse = resp.json().await?;
    println!("{}:", list.path);
    for obj in list.objects {
        if !long {
            println!("  {}", obj.name);
        } else {
            for r in obj.replicas {
                let status_ch = if r.status == rods_core::ReplicaStatus::Good { '&' } else { 'X' };
                println!(
                    "  {:<12} {:>2} {:<15} {:>12} {} {} {}",
                    obj.owner,
                    r.replica_num,
                    r.resource_name,
                    r.size_bytes,
                    r.modified_at.format("%Y-%m-%d.%H:%M"),
                    status_ch,
                    obj.name
                );
                if very_long {
                    println!(
                        "        sha256:{}  {}",
                        r.checksum.as_deref().unwrap_or("-"),
                        r.physical_path
                    );
                }
            }
        }
    }
    for sub in list.subcollections {
        println!("  C- {sub}");
    }
    Ok(())
}

async fn cmd_iput(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut force = false;
    let mut verbose = false;
    let mut resource: Option<String> = None;
    let mut threads: usize = 4;
    let mut positional = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-f" => {
                force = true;
                i += 1;
            }
            "-v" => {
                verbose = true;
                i += 1;
            }
            "-R" if i + 1 < args.len() => {
                resource = Some(args[i + 1].clone());
                i += 2;
            }
            "-N" if i + 1 < args.len() => {
                threads = args[i + 1].parse::<usize>()?.max(1);
                i += 2;
            }
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }
    if positional.is_empty() {
        bail!("usage: iput [-f] [-v] [-R resc] [-N threads] <local_file> [remote_path]");
    }

    let local_path = PathBuf::from(&positional[0]);
    let file_len = fs::metadata(&local_path)
        .with_context(|| format!("stat {}", local_path.display()))?
        .len();
    let fname = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid local filename"))?;

    let remote_logical = match positional.get(1) {
        Some(r) => resolve_logical_path(r, &sess),
        None => format!("{}/{}", current_collection(&sess), fname),
    };

    let started = Instant::now();
    let client = http_client();

    // 1. Initiate upload with rods-ctrl -> get Ed25519 CapabilityTicket
    let init_resp: InitiateUploadResponse = check_resp(
        client
            .post(format!("{}/v1/transfers/upload/initiate", sess.endpoint))
            .bearer_auth(&sess.token)
            .json(&InitiateUploadRequest {
                logical_path: remote_logical.clone(),
                resource_name: resource,
                size_bytes: file_len,
                force,
            })
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;

    // 2. Stream parallel chunks directly to rods-mover (zero DB / ctrl round-trips)
    let mut chunks = Vec::new();
    let mut offset = 0u64;
    if file_len == 0 {
        chunks.push((0u64, 0usize));
    } else {
        while offset < file_len {
            let len = (file_len - offset).min(CHUNK_SIZE) as usize;
            chunks.push((offset, len));
            offset += len as u64;
        }
    }

    let sem = Arc::new(tokio::sync::Semaphore::new(threads));
    let mut handles = Vec::new();
    let mover_base = init_resp.mover_url.trim_end_matches('/').to_string();

    for (off, len) in chunks {
        let permit = sem.clone().acquire_owned().await?;
        let client = client.clone();
        let local = local_path.clone();
        let url = format!("{mover_base}/v1/chunks/{}?offset={off}", init_resp.replica_id);
        let ticket = init_resp.ticket.clone();

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let buf = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                let mut data = vec![0u8; len];
                if len > 0 {
                    let f = File::open(&local)?;
                    f.read_exact_at(&mut data, off)?;
                }
                Ok(data)
            })
            .await??;

            check_resp(
                client
                    .put(&url)
                    .header("X-Rods-Ticket", &ticket)
                    .body(buf)
                    .send()
                    .await?,
            )
            .await?;
            Ok::<_, anyhow::Error>(())
        }));
    }

    for h in handles {
        h.await??;
    }

    // 3. Finalize on rods-mover -> get signed CommitReceipt with SHA-256
    let fin: FinalizeMoverResponse = check_resp(
        client
            .post(format!("{mover_base}/v1/uploads/{}/finalize", init_resp.replica_id))
            .header("X-Rods-Ticket", &init_resp.ticket)
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;

    // 4. Commit signed receipt to rods-ctrl
    check_resp(
        client
            .post(format!("{}/v1/transfers/upload/complete", sess.endpoint))
            .bearer_auth(&sess.token)
            .json(&CompleteUploadRequest {
                signed_receipt: fin.signed_receipt,
            })
            .send()
            .await?,
    )
    .await?;

    if verbose {
        let secs = started.elapsed().as_secs_f64().max(0.001);
        let mb = fin.bytes_written as f64 / (1024.0 * 1024.0);
        println!(
            "   {:<30} {:.3} MB | {:.3} sec | {} thr | {:.3} MB/s | sha256:{}",
            fname,
            mb,
            secs,
            threads,
            mb / secs,
            &fin.sha256[..16]
        );
    }
    Ok(())
}

async fn cmd_iget(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut force = false;
    let mut verbose = false;
    let mut resource: Option<String> = None;
    let mut threads: usize = 4;
    let mut positional = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-f" => {
                force = true;
                i += 1;
            }
            "-v" => {
                verbose = true;
                i += 1;
            }
            "-R" if i + 1 < args.len() => {
                resource = Some(args[i + 1].clone());
                i += 2;
            }
            "-N" if i + 1 < args.len() => {
                threads = args[i + 1].parse::<usize>()?.max(1);
                i += 2;
            }
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }
    if positional.is_empty() {
        bail!("usage: iget [-f] [-v] [-R resc] [-N threads] <remote_path> [local_file]");
    }

    let remote_logical = resolve_logical_path(&positional[0], &sess);
    let default_name = Path::new(&remote_logical)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid remote path"))?
        .to_string();
    let local_path = PathBuf::from(
        positional
            .get(1)
            .map(|s| s.as_str())
            .unwrap_or(&default_name),
    );
    if local_path.exists() && !force {
        bail!("local file exists (use -f to overwrite): {}", local_path.display());
    }

    let started = Instant::now();
    let client = http_client();

    // 1. Request download ticket from rods-ctrl
    let init: InitiateDownloadResponse = check_resp(
        client
            .post(format!("{}/v1/transfers/download/initiate", sess.endpoint))
            .bearer_auth(&sess.token)
            .json(&InitiateDownloadRequest {
                logical_path: remote_logical,
                resource_name: resource,
            })
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;

    // Pre-create local file
    {
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&local_path)?;
        f.set_len(init.size_bytes)?;
    }

    // 2. Parallel byte-range download directly from rods-mover
    let mover_base = init.mover_url.trim_end_matches('/').to_string();
    let mut ranges = Vec::new();
    let mut offset = 0u64;
    while offset < init.size_bytes {
        let end = (offset + CHUNK_SIZE - 1).min(init.size_bytes - 1);
        ranges.push((offset, end));
        offset = end + 1;
    }

    let sem = Arc::new(tokio::sync::Semaphore::new(threads));
    let mut handles = Vec::new();
    for (start, end) in ranges {
        let permit = sem.clone().acquire_owned().await?;
        let client = client.clone();
        let local = local_path.clone();
        let url = format!("{mover_base}/v1/objects/{}", init.replica_id);
        let ticket = init.ticket.clone();

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let data = check_resp(
                client
                    .get(&url)
                    .header("X-Rods-Ticket", &ticket)
                    .header("Range", format!("bytes={start}-{end}"))
                    .send()
                    .await?,
            )
            .await?
            .bytes()
            .await?;

            tokio::task::spawn_blocking(move || -> Result<()> {
                let f = OpenOptions::new().write(true).open(&local)?;
                f.write_all_at(&data, start)?;
                Ok(())
            })
            .await??;
            Ok::<_, anyhow::Error>(())
        }));
    }

    for h in handles {
        h.await??;
    }

    // 3. Verify SHA-256 against catalog checksum if present
    if let Some(expected_sha) = init.sha256 {
        let local = local_path.clone();
        let actual_sha = tokio::task::spawn_blocking(move || -> Result<String> {
            let mut f = File::open(&local)?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hex::encode(hasher.finalize()))
        })
        .await??;
        if actual_sha != normalize_sha256(&expected_sha) {
            bail!("checksum mismatch: expected {expected_sha}, got {actual_sha}");
        }
    }

    if verbose {
        let secs = started.elapsed().as_secs_f64().max(0.001);
        let mb = init.size_bytes as f64 / (1024.0 * 1024.0);
        println!(
            "   {:<30} {:.3} MB | {:.3} sec | {} thr | {:.3} MB/s",
            default_name,
            mb,
            secs,
            threads,
            mb / secs
        );
    }
    Ok(())
}

async fn cmd_irm(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let client = http_client();
    let mut force = false;
    let mut unregister = false;
    let mut targets = Vec::new();
    for a in args {
        if a == "-f" || a == "--force" {
            force = true;
        } else if a == "-U" || a == "--unregister" {
            unregister = true;
        } else if !a.starts_with('-') {
            targets.push(a.as_str());
        }
    }
    if targets.is_empty() {
        bail!("usage: irm [-f] [-U] <logical_path>...");
    }
    for a in targets {
        let logical = resolve_logical_path(a, &sess);
        check_resp(
            client
                .delete(format!("{}/v1/objects", sess.endpoint))
                .query(&[
                    ("path", logical.as_str()),
                    ("force", if force { "true" } else { "false" }),
                    ("unregister", if unregister { "true" } else { "false" }),
                ])
                .bearer_auth(&sess.token)
                .send()
                .await?,
        )
        .await?;
    }
    Ok(())
}

async fn cmd_imeta(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let client = http_client();
    if args.len() < 3 {
        bail!("usage: imeta <add|ls|rm> <-d|-C|-R|-u> <target> [attr] [val] [unit]");
    }
    let op = args[0].as_str();
    let (target_kind, logical) = match args[1].as_str() {
        "-d" => ("object", resolve_logical_path(&args[2], &sess)),
        "-C" => ("collection", resolve_logical_path(&args[2], &sess)),
        "-R" => ("resource", args[2].clone()),
        "-u" => ("principal", args[2].clone()),
        other => bail!("unsupported imeta target flag: {other} (use -d, -C, -R, or -u)"),
    };

    match op {
        "ls" => {
            let resp: ListAvusResponse = check_resp(
                client
                    .get(format!("{}/v1/avus", sess.endpoint))
                    .query(&[("target_kind", target_kind), ("path", &logical)])
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            println!("AVUs defined for {target_kind} {}:", resp.logical_path);
            for a in resp.avus {
                println!("attribute: {}", a.attribute);
                println!("value: {}", a.value);
                println!("units: {}", a.unit);
                println!("----");
            }
        }
        "add" | "rm" => {
            if args.len() < 5 {
                bail!("usage: imeta {op} <-d|-C|-R|-u> <target> <attr> <val> [unit]");
            }
            let req = AvuMutationRequest {
                target_kind: target_kind.into(),
                logical_path: logical,
                avu: AvuItem {
                    attribute: args[3].clone(),
                    value: args[4].clone(),
                    unit: args.get(5).cloned().unwrap_or_default(),
                },
            };
            let builder = if op == "add" {
                client.post(format!("{}/v1/avus", sess.endpoint))
            } else {
                client.delete(format!("{}/v1/avus", sess.endpoint))
            };
            check_resp(builder.bearer_auth(&sess.token).json(&req).send().await?).await?;
        }
        other => bail!("unsupported imeta op: {other}"),
    }
    Ok(())
}

fn format_json_cell(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "NULL".to_string(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

async fn cmd_iquery(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut sql_only = false;
    let mut as_json = false;
    let mut limit: Option<i64> = None;
    let mut query_parts = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sql-only" => {
                sql_only = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--limit" if i + 1 < args.len() => {
                limit = Some(args[i + 1].parse::<i64>().context("invalid --limit value")?);
                i += 2;
            }
            _ => {
                query_parts.push(args[i].clone());
                i += 1;
            }
        }
    }

    if query_parts.is_empty() {
        bail!("usage: iquery [--sql-only] [--limit <N>] [--json] <query...>");
    }
    let query = query_parts.join(" ");

    let client = http_client();
    let resp: QueryResponse = check_resp(
        client
            .post(format!("{}/v1/query", sess.endpoint))
            .bearer_auth(&sess.token)
            .json(&QueryRequest {
                query,
                sql_only,
                limit,
            })
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }

    if sql_only {
        if let Some(sql) = resp.sql {
            println!("SQL:\n{sql}");
        }
        if let Some(params) = resp.params {
            println!("PARAMS:\n{}", serde_json::to_string(&params)?);
        }
        return Ok(());
    }

    println!("{}", resp.columns.join("\t"));
    for row in resp.rows {
        let line: Vec<String> = row.iter().map(format_json_cell).collect();
        println!("{}", line.join("\t"));
    }
    Ok(())
}

async fn cmd_ichmod(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut recursive = false;
    let mut positional = Vec::new();

    for a in args {
        if a == "-r" {
            recursive = true;
        } else {
            positional.push(a.clone());
        }
    }
    if positional.len() == 2
        && matches!(
            positional[0].to_ascii_lowercase().as_str(),
            "inherit" | "noinherit"
        )
    {
        let permission = positional[0].clone();
        let path = resolve_logical_path(&positional[1], &sess);
        let client = http_client();
        check_resp(
            client
                .post(format!("{}/v1/acls", sess.endpoint))
                .bearer_auth(&sess.token)
                .json(&SetAclRequest {
                    path: path.clone(),
                    principal: String::new(),
                    permission: permission.clone(),
                    recursive,
                })
                .send()
                .await?,
        )
        .await?;
        println!("Set '{permission}' on {path}");
        return Ok(());
    }
    if positional.len() < 3 {
        bail!("usage: ichmod [-r] <permission> <user|group> <path> | ichmod [-r] <inherit|noinherit> <collection>");
    }
    let permission = positional[0].clone();
    let principal = positional[1].clone();
    let path = resolve_logical_path(&positional[2], &sess);

    let client = http_client();
    check_resp(
        client
            .post(format!("{}/v1/acls", sess.endpoint))
            .bearer_auth(&sess.token)
            .json(&SetAclRequest {
                path: path.clone(),
                principal: principal.clone(),
                permission: permission.clone(),
                recursive,
            })
            .send()
            .await?,
    )
    .await?;
    println!("Set ACL '{permission}' for '{principal}' on {path}");
    Ok(())
}

async fn cmd_irepl(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut target_resource: Option<String> = None;
    let mut positional = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-R" if i + 1 < args.len() => {
                target_resource = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }
    if positional.is_empty() {
        bail!("usage: irepl [-R target_resc] <path>");
    }
    let logical_path = resolve_logical_path(&positional[0], &sess);

    let client = http_client();
    let resp: ReplicateResponse = check_resp(
        client
            .post(format!("{}/v1/objects/replicate", sess.endpoint))
            .bearer_auth(&sess.token)
            .json(&ReplicateRequest {
                logical_path: logical_path.clone(),
                target_resource,
            })
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;
    println!(
        "Replicated {} -> resource '{}' (replica_num={}, size={}, sha256={})",
        logical_path, resp.resource_name, resp.replica_num, resp.size_bytes, resp.sha256
    );
    Ok(())
}

async fn cmd_itrim(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut min_copies: Option<usize> = None;
    let mut resource_name: Option<String> = None;
    let mut positional = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-N" if i + 1 < args.len() => {
                min_copies = Some(args[i + 1].parse::<usize>().context("invalid -N value")?);
                i += 2;
            }
            "-S" if i + 1 < args.len() => {
                resource_name = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }
    if positional.is_empty() {
        bail!("usage: itrim [-N min_copies] [-S resc] <path>");
    }
    let logical_path = resolve_logical_path(&positional[0], &sess);

    let client = http_client();
    let resp: TrimResponse = check_resp(
        client
            .post(format!("{}/v1/objects/trim", sess.endpoint))
            .bearer_auth(&sess.token)
            .json(&TrimRequest {
                logical_path: logical_path.clone(),
                resource_name,
                min_copies,
            })
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;
    println!(
        "Trimmed {:?} from {} (remaining good replicas: {})",
        resp.trimmed_replicas, logical_path, resp.remaining_good_replicas
    );
    Ok(())
}

async fn cmd_irestore(args: &[String]) -> Result<()> {
    let mut status_only = false;
    let mut resource: Option<String> = None;
    let mut days: Option<u32> = None;
    let mut tier: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--status" | "-s" => {
                status_only = true;
                i += 1;
            }
            "-R" | "--resource" if i + 1 < args.len() => {
                resource = Some(args[i + 1].clone());
                i += 2;
            }
            "--days" | "-d" if i + 1 < args.len() => {
                days = Some(args[i + 1].parse()?);
                i += 2;
            }
            "--tier" | "-t" if i + 1 < args.len() => {
                tier = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }
    if pos.is_empty() {
        bail!("usage: irestore [--status] [-R resource] [--days N] [--tier Standard|Expedited|Bulk] <logical_path>");
    }

    let sess = load_session()?;
    let logical_path = resolve_logical_path(&pos[0], &sess);
    let mut query: Vec<(&str, String)> = vec![("path", logical_path)];
    if let Some(r) = resource {
        query.push(("resource", r));
    }
    if let Some(d) = days {
        query.push(("days", d.to_string()));
    }
    if let Some(t) = tier {
        query.push(("tier", t));
    }

    let client = http_client();
    let url = format!("{}/v1/objects/restore", sess.endpoint);
    let req = if status_only {
        client.get(&url)
    } else {
        client.post(&url)
    };
    let resp = check_resp(
        req.header("authorization", format!("Bearer {}", sess.token))
            .query(&query)
            .send()
            .await?,
    )
    .await?;
    let val: serde_json::Value = resp.json().await?;
    println!("{}", serde_json::to_string_pretty(&val)?);
    Ok(())
}

fn cmd_ipwd() -> Result<()> {
    let sess = load_session()?;
    println!("{}", current_collection(&sess));
    Ok(())
}

async fn cmd_icd(args: &[String]) -> Result<()> {
    let mut sess = load_session()?;
    let target = if args.is_empty() {
        home_collection(&sess)
    } else {
        resolve_logical_path(&args[0], &sess)
    };
    let client = http_client();
    check_resp(
        client
            .get(format!("{}/v1/collections/list", sess.endpoint))
            .bearer_auth(&sess.token)
            .query(&[("path", target.as_str())])
            .send()
            .await?,
    )
    .await
    .with_context(|| format!("collection does not exist or is not accessible: {target}"))?;
    sess.cwd = Some(target);
    save_session(&sess)?;
    Ok(())
}

fn cmd_iexit() -> Result<()> {
    let p = session_file_path();
    if p.exists() {
        fs::remove_file(&p)?;
        println!("Logged out (removed {})", p.display());
    } else {
        println!("Not logged in");
    }
    Ok(())
}

async fn cmd_ipasswd(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let new_pw = match args.first() {
        Some(p) => p.clone(),
        None => {
            eprint!("New password for {}: ", sess.username);
            let mut buf = String::new();
            io::stdin().read_line(&mut buf)?;
            buf.trim_end_matches(&['\r', '\n'][..]).to_string()
        }
    };
    if new_pw.is_empty() {
        bail!("password must not be empty");
    }
    let client = http_client();
    check_resp(
        client
            .patch(format!("{}/v1/users/{}", sess.endpoint, sess.username))
            .bearer_auth(&sess.token)
            .json(&ModifyUserRequest {
                field: "password".into(),
                value: new_pw,
            })
            .send()
            .await?,
    )
    .await?;
    println!("Password updated for '{}'", sess.username);
    Ok(())
}

async fn cmd_iuserinfo(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let target = args
        .first()
        .cloned()
        .unwrap_or_else(|| sess.username.clone());
    let client = http_client();
    let users: Vec<UserInfo> = check_resp(
        client
            .get(format!("{}/v1/users", sess.endpoint))
            .bearer_auth(&sess.token)
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;
    let user = users
        .into_iter()
        .find(|u| u.name == target)
        .ok_or_else(|| anyhow!("user not found: {target}"))?;

    let groups: Vec<GroupInfo> = check_resp(
        client
            .get(format!("{}/v1/groups", sess.endpoint))
            .bearer_auth(&sess.token)
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;

    println!("name: {}", user.name);
    println!("id: {}", user.principal_id);
    println!(
        "type: {}",
        if user.kind == "admin" {
            "rodsadmin"
        } else {
            "rodsuser"
        }
    );
    println!("zone: {}", user.zone);
    for g in groups {
        if g.members.iter().any(|m| m == &user.name) {
            println!("member of group: {}", g.name);
        }
    }
    Ok(())
}

async fn cmd_imv(args: &[String]) -> Result<()> {
    if args.len() < 2 {
        bail!("usage: imv <src_logical_path> <dst_logical_path>");
    }
    let sess = load_session()?;
    let src = resolve_logical_path(&args[0], &sess);
    let mut dst = resolve_logical_path(&args[1], &sess);
    let client = http_client();
    // As iCommands' imv: onto an existing collection means into it.
    let dst_is_coll = client
        .get(format!("{}/v1/collections/list", sess.endpoint))
        .bearer_auth(&sess.token)
        .query(&[("path", dst.as_str())])
        .send()
        .await?
        .status()
        .is_success();
    if dst_is_coll {
        let name = src.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
        dst = format!("{}/{name}", dst.trim_end_matches('/'));
    }
    check_resp(
        client
            .post(format!("{}/v1/objects/move", sess.endpoint))
            .bearer_auth(&sess.token)
            .json(&MovePathRequest {
                src: src.clone(),
                dst: dst.clone(),
            })
            .send()
            .await?,
    )
    .await?;
    println!("Moved {src} -> {dst}");
    Ok(())
}

/// Server-side copy of one data object (`POST /v1/objects/copy`): the data goes from mover
/// to mover and never through this client. `Ok(false)` when the server does not have the
/// endpoint (older rods-ctrl), so the caller can fall back to download + upload.
async fn server_copy(src: &str, dst: &str, resource: Option<&str>, force: bool) -> Result<bool> {
    let sess = load_session()?;
    let client = http_client();
    let resp = client
        .post(format!("{}/v1/objects/copy", sess.endpoint))
        .bearer_auth(&sess.token)
        .json(&serde_json::json!({
            "src_path": resolve_logical_path(src, &sess),
            "dst_path": resolve_logical_path(dst, &sess),
            "resource_name": resource,
            "force": force,
        }))
        .send()
        .await?;
    if matches!(resp.status().as_u16(), 404 | 405) && resp.headers().get("content-type").is_none_or(|v| !v.to_str().unwrap_or("").contains("json")) {
        return Ok(false);
    }
    check_resp(resp).await?;
    Ok(true)
}

async fn cmd_icp(args: &[String]) -> Result<()> {
    let mut resource: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-R" | "--resource" if i + 1 < args.len() => {
                resource = Some(args[i + 1].clone());
                i += 2;
            }
            "-f" | "-K" | "-r" => {
                i += 1;
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }
    if pos.len() < 2 {
        bail!("usage: icp [-R resource] <src_logical_path> <dst_logical_path>");
    }
    let force = args.iter().any(|a| a == "-f");
    if server_copy(&pos[0], &pos[1], resource.as_deref(), force).await? {
        return Ok(());
    }
    let tmp = std::env::temp_dir().join(format!(
        "rods_icp_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let tmp_str = tmp.to_string_lossy().into_owned();
    let get_res = cmd_iget(&[pos[0].clone(), tmp_str.clone()]).await;
    if let Err(e) = get_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let mut put_args = Vec::new();
    if let Some(r) = resource {
        put_args.push("-R".into());
        put_args.push(r);
    }
    put_args.push(tmp_str);
    put_args.push(pos[1].clone());
    let put_res = cmd_iput(&put_args).await;
    let _ = fs::remove_file(&tmp);
    put_res
}

async fn cmd_ichksum(args: &[String]) -> Result<()> {
    let pos: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if pos.is_empty() {
        bail!("usage: ichksum <logical_path>");
    }
    let sess = load_session()?;
    let target = resolve_logical_path(pos[0], &sess);
    let (coll, name) = target
        .rsplit_once('/')
        .ok_or_else(|| anyhow!("invalid logical path: {target}"))?;
    let coll_path = if coll.is_empty() { "/" } else { coll };
    let client = http_client();
    let listing: ListCollectionResponse = check_resp(
        client
            .get(format!("{}/v1/collections/list", sess.endpoint))
            .bearer_auth(&sess.token)
            .query(&[("path", coll_path)])
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;

    let obj = listing
        .objects
        .into_iter()
        .find(|o| o.name == name)
        .ok_or_else(|| anyhow!("data object not found: {target}"))?;
    let checksum = obj
        .replicas
        .first()
        .and_then(|r| r.checksum.as_deref())
        .unwrap_or("");
    println!("    {}    {}", obj.name, irods_sha2(checksum));
    Ok(())
}

async fn cmd_itouch(args: &[String]) -> Result<()> {
    let mut resource: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-R" | "--resource" if i + 1 < args.len() => {
                resource = Some(args[i + 1].clone());
                i += 2;
            }
            other if other.starts_with('-') => {
                i += 1;
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }
    if pos.is_empty() {
        bail!("usage: itouch [-R resource] <logical_path>");
    }
    let tmp = std::env::temp_dir().join(format!(
        "rods_itouch_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    File::create(&tmp)?;
    let mut put_args = Vec::new();
    if let Some(r) = resource {
        put_args.push("-R".into());
        put_args.push(r);
    }
    put_args.push(tmp.to_string_lossy().into_owned());
    put_args.push(pos[0].clone());
    let res = cmd_iput(&put_args).await;
    let _ = fs::remove_file(&tmp);
    res
}

async fn cmd_irule(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut delay_secs: Option<i64> = None;
    let mut frequency = String::new();
    let mut priority = String::new();
    let mut rule_file: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--delay" if i + 1 < args.len() => {
                delay_secs = Some(args[i + 1].parse().context("invalid --delay seconds")?);
                i += 2;
            }
            "--freq" | "--frequency" if i + 1 < args.len() => {
                frequency = args[i + 1].clone();
                if delay_secs.is_none() {
                    delay_secs = Some(0);
                }
                i += 2;
            }
            "--priority" if i + 1 < args.len() => {
                priority = args[i + 1].clone();
                i += 2;
            }
            "-F" if i + 1 < args.len() => {
                rule_file = Some(args[i + 1].clone());
                i += 2;
            }
            // Rule engine instance (`-r irods_rule_engine_plugin-...`): there is one engine.
            "-r" if i + 1 < args.len() => {
                i += 2;
            }
            "-s" | "-t" | "-v" | "-l" => {
                i += 1;
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }
    let from_file = rule_file.is_some();
    let rule_text = if let Some(f) = rule_file {
        fs::read_to_string(&f).with_context(|| format!("read rule file {f}"))?
    } else if !pos.is_empty() {
        pos[0].clone()
    } else {
        bail!("usage: irule [-d <delay_secs>] [--freq '<spec>'] [-F <file> | <rule_text>]");
    };
    // Like iRODS irule: INPUT/OUTPUT lines of a rule file declare parameters; INPUT
    // defaults are overridden by `*name=value` arguments (with -F every argument is one,
    // otherwise the second argument holds `%`-separated inputs).
    let (rule_text, mut params) = split_rule_io(&rule_text);
    let overrides: Vec<String> = if from_file {
        pos.clone()
    } else {
        pos.get(1).map(|s| s.split('%').map(str::to_string).collect()).unwrap_or_default()
    };
    for o in overrides {
        if let Some((k, v)) = o.split_once('=') {
            let k = k.trim().to_string();
            if !k.starts_with('*') {
                continue;
            }
            match params.iter_mut().find(|(n, _)| *n == k) {
                Some(p) => p.1 = v.trim().to_string(),
                None => params.push((k, v.trim().to_string())),
            }
        }
    }

    let client = http_client();
    if let Some(delay) = delay_secs {
        let info: DelayRuleInfo = check_resp(
            client
                .post(format!("{}/v1/rules/delay", sess.endpoint))
                .bearer_auth(&sess.token)
                .json(&ScheduleDelayRuleRequest {
                    rule_name: rule_text.lines().next().unwrap_or("rule").to_string(),
                    rule_body: rule_text,
                    delay_seconds: delay,
                    frequency,
                    priority,
                })
                .send()
                .await?,
        )
        .await?
        .json()
        .await?;
        println!(
            "Scheduled delay rule id={} (next_run={}, freq='{}')",
            info.rule_exec_id, info.next_run_at, info.exe_frequency
        );
    } else {
        let out: ExecRuleResponse = check_resp(
            client
                .post(format!("{}/v1/rules/exec", sess.endpoint))
                .bearer_auth(&sess.token)
                .json(&ExecRuleRequest {
                    rule_text,
                    args: Vec::new(),
                    params,
                })
                .send()
                .await?,
        )
        .await?
        .json()
        .await?;
        if !out.stdout.is_empty() {
            print!("{}", out.stdout);
        }
        if !out.stderr.is_empty() {
            eprint!("{}", out.stderr);
        }
        if out.status != 0 {
            bail!("rule exited with status {}", out.status);
        }
    }
    Ok(())
}

/// Strip the INPUT/OUTPUT lines of an iRODS rule file and return the INPUT defaults.
fn split_rule_io(text: &str) -> (String, Vec<(String, String)>) {
    let mut body = Vec::new();
    let mut params = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        let upper = t.get(..7).map(str::to_ascii_uppercase).unwrap_or_default();
        if upper.starts_with("INPUT ") || upper.starts_with("INPUT\t") {
            for part in split_outside_quotes(&t[6..], ',') {
                let part = part.trim();
                if let Some((k, v)) = part.split_once('=') {
                    if k.trim().starts_with('*') {
                        params.push((k.trim().to_string(), v.trim().to_string()));
                    }
                }
            }
        } else if upper.starts_with("OUTPUT ") || upper.starts_with("OUTPUT\t") {
            continue;
        } else {
            body.push(line);
        }
    }
    (body.join("\n"), params)
}

fn split_outside_quotes(s: &str, sep: char) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == sep => {
                out.push(String::new());
                continue;
            }
            _ => {}
        }
        out.last_mut().expect("non-empty").push(c);
    }
    out
}

async fn cmd_iqstat() -> Result<()> {
    let sess = load_session()?;
    let client = http_client();
    let list: Vec<DelayRuleInfo> = check_resp(
        client
            .get(format!("{}/v1/rules/delay", sess.endpoint))
            .bearer_auth(&sess.token)
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;
    println!("id\tuser\tstatus\tpriority\tnext_run\tfrequency\tname");
    for r in list {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            r.rule_exec_id,
            r.user_name,
            r.exe_status,
            r.priority,
            r.next_run_at.to_rfc3339(),
            r.exe_frequency,
            r.rule_name
        );
    }
    Ok(())
}

async fn cmd_iqmod(args: &[String]) -> Result<()> {
    if args.len() < 3 {
        bail!("usage: iqmod <rule_exec_id> <priority|frequency|delay_seconds|rule_body|status> <value>");
    }
    let sess = load_session()?;
    let client = http_client();
    let updated: DelayRuleInfo = check_resp(
        client
            .patch(format!("{}/v1/rules/delay/{}", sess.endpoint, args[0]))
            .bearer_auth(&sess.token)
            .json(&ModifyDelayRuleRequest {
                field: args[1].clone(),
                value: args[2].clone(),
            })
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;
    println!(
        "Modified delay rule id={} (status={}, next_run={}, freq='{}')",
        updated.rule_exec_id, updated.exe_status, updated.next_run_at, updated.exe_frequency
    );
    Ok(())
}

async fn cmd_iqdel(args: &[String]) -> Result<()> {
    if args.is_empty() {
        bail!("usage: iqdel <rule_exec_id>...");
    }
    let sess = load_session()?;
    let client = http_client();
    for id in args {
        check_resp(
            client
                .delete(format!("{}/v1/rules/delay/{}", sess.endpoint, id))
                .bearer_auth(&sess.token)
                .send()
                .await?,
        )
        .await?;
        println!("Deleted delay rule {id}");
    }
    Ok(())
}

async fn cmd_iticket(args: &[String]) -> Result<()> {
    if args.is_empty() {
        bail!("usage: iticket <create|ls|mod|delete> ...");
    }
    let sess = load_session()?;
    let client = http_client();
    match args[0].as_str() {
        "create" => {
            if args.len() < 3 {
                bail!("usage: iticket create <read|write> <logical_path> [ticket_string]");
            }
            let logical = resolve_logical_path(&args[2], &sess);
            let info: TicketInfo = check_resp(
                client
                    .post(format!("{}/v1/tickets", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .json(&CreateTicketRequest {
                        ticket_type: args[1].clone(),
                        logical_path: logical,
                        ticket_string: args.get(3).cloned(),
                        uses_limit: None,
                        write_file_limit: None,
                        write_byte_limit: None,
                        expires_at: None,
                    })
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            println!("ticket:{}", info.ticket_string);
        }
        "ls" => {
            let list: Vec<TicketInfo> = check_resp(
                client
                    .get(format!("{}/v1/tickets", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            for t in list {
                println!(
                    "{}\t{}\t{}\tuses={}/{}\twrites={}/{}\t{}",
                    t.ticket_string,
                    t.ticket_type,
                    t.owner_name,
                    t.uses_count,
                    t.uses_limit,
                    t.write_file_count,
                    t.write_file_limit,
                    t.target_path
                );
            }
        }
        "mod" => {
            if args.len() < 4 {
                bail!("usage: iticket mod <ticket_string> <uses|write-file|write-byte|expire> <value>");
            }
            check_resp(
                client
                    .patch(format!("{}/v1/tickets/{}", sess.endpoint, args[1]))
                    .bearer_auth(&sess.token)
                    .json(&ModifyTicketRequest {
                        field: args[2].clone(),
                        value: args[3].clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;
            println!("Modified ticket '{}'", args[1]);
        }
        "delete" => {
            if args.len() < 2 {
                bail!("usage: iticket delete <ticket_string>");
            }
            check_resp(
                client
                    .delete(format!("{}/v1/tickets/{}", sess.endpoint, args[1]))
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?;
            println!("Deleted ticket '{}'", args[1]);
        }
        other => bail!("unsupported iticket subcommand: {other}"),
    }
    Ok(())
}

async fn cmd_iquota(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let client = http_client();
    match args.first().map(|s| s.as_str()) {
        Some("set") => {
            if args.len() < 4 {
                bail!("usage: iquota set <collection> <max_objects|none> <max_bytes|none>");
            }
            let coll = resolve_logical_path(&args[1], &sess);
            let max_objects = if args[2].eq_ignore_ascii_case("none") {
                None
            } else {
                Some(args[2].parse()?)
            };
            let max_bytes = if args[3].eq_ignore_ascii_case("none") {
                None
            } else {
                Some(args[3].parse()?)
            };
            let q: LogicalQuotaInfo = check_resp(
                client
                    .post(format!("{}/v1/quotas", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .json(&SetLogicalQuotaRequest {
                        collection_path: coll,
                        max_objects,
                        max_bytes,
                    })
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            println!(
                "Quota on {}: objects={}/{:?}, bytes={}/{:?}",
                q.collection_path, q.current_objects, q.max_objects, q.current_bytes, q.max_bytes
            );
        }
        Some("rm") | Some("delete") => {
            if args.len() < 2 {
                bail!("usage: iquota rm <collection>");
            }
            let coll = resolve_logical_path(&args[1], &sess);
            check_resp(
                client
                    .delete(format!("{}/v1/quotas", sess.endpoint))
                    .query(&[("path", coll.as_str())])
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?;
            println!("Removed logical quota on {coll}");
        }
        _ => {
            let mut req = client
                .get(format!("{}/v1/quotas", sess.endpoint))
                .bearer_auth(&sess.token);
            if let Some(p) = args.first() {
                let coll = resolve_logical_path(p, &sess);
                req = req.query(&[("path", coll)]);
            }
            let list: Vec<LogicalQuotaInfo> = check_resp(req.send().await?).await?.json().await?;
            if list.is_empty() {
                println!("No logical quotas configured.");
            }
            for q in list {
                println!(
                    "{}\tobjects={}/{}\tbytes={}/{}",
                    q.collection_path,
                    q.current_objects,
                    q.max_objects
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "unlimited".into()),
                    q.current_bytes,
                    q.max_bytes
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "unlimited".into())
                );
            }
        }
    }
    Ok(())
}

/// Catalog checksums are hex SHA-256 or iRODS-style `sha2:<base64>` (what Yoda's
/// msiDataObjChksum stores); compare them as lowercase hex.
fn normalize_sha256(sum: &str) -> String {
    use base64::Engine as _;
    if let Some(b64) = sum.strip_prefix("sha2:") {
        if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            return hex::encode(raw);
        }
    }
    sum.trim().to_ascii_lowercase()
}

/// A catalog checksum in iRODS `sha2:<base64>` form, as `ichksum` prints it.
fn irods_sha2(sum: &str) -> String {
    use base64::Engine as _;
    if sum.is_empty() || sum.starts_with("sha2:") {
        return sum.to_string();
    }
    match hex::decode(sum.trim()) {
        Ok(raw) => format!("sha2:{}", base64::engine::general_purpose::STANDARD.encode(raw)),
        Err(_) => sum.to_string(),
    }
}

fn replica_sums(obj: &rods_core::DataObjectInfo) -> Vec<String> {
    obj.replicas.iter().filter_map(|r| r.checksum.as_deref()).map(normalize_sha256).collect()
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Options shared by every step of an `irsync` run.
struct RsyncOpts {
    recursive: bool,
    resource: Option<String>,
    threads: Option<String>,
}

async fn list_collection_opt(
    client: &Client,
    sess: &SessionFile,
    path: &str,
) -> Option<ListCollectionResponse> {
    let resp = client
        .get(format!("{}/v1/collections/list", sess.endpoint))
        .bearer_auth(&sess.token)
        .query(&[("path", path)])
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let listing: ListCollectionResponse = resp.json().await.ok()?;
    // Some servers answer a data object path with an empty listing of the parent;
    // only accept a listing of exactly this collection.
    (listing.path.trim_end_matches('/') == path.trim_end_matches('/')).then_some(listing)
}

/// Checksum of the remote data object at `logical`, if it exists.
async fn remote_object_checksums(
    client: &Client,
    sess: &SessionFile,
    logical: &str,
) -> Option<Vec<String>> {
    let (coll, name) = logical.rsplit_once('/')?;
    let coll_path = if coll.is_empty() { "/" } else { coll };
    let listing = list_collection_opt(client, sess, coll_path).await?;
    let obj = listing.objects.into_iter().find(|o| o.name == name)?;
    Some(replica_sums(&obj))
}

fn rsync_transfer_args(opts: &RsyncOpts, force: bool) -> Vec<String> {
    let mut a = Vec::new();
    if force {
        a.push("-f".to_string());
    }
    if let Some(r) = &opts.resource {
        a.push("-R".into());
        a.push(r.clone());
    }
    if let Some(n) = &opts.threads {
        a.push("-N".into());
        a.push(n.clone());
    }
    a
}

/// Copy one data object iRODS -> iRODS unless the target already has the same checksum.
async fn rsync_remote_object(
    src: &str,
    src_checksums: &[String],
    dst: &str,
    dst_checksums: Option<&[String]>,
    opts: &RsyncOpts,
) -> Result<()> {
    if let Some(dst_sums) = dst_checksums {
        if src_checksums.iter().any(|s| dst_sums.contains(s)) {
            return Ok(());
        }
    }
    // The server verifies the copy against the mover's checksum of what it stored, which
    // covers -K.
    if server_copy(src, dst, opts.resource.as_deref(), dst_checksums.is_some()).await? {
        return Ok(());
    }
    let tmp = std::env::temp_dir().join(format!(
        "rods_irsync_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let tmp_str = tmp.to_string_lossy().into_owned();
    // iget verifies the catalog checksum of the source, which is what -K asks for.
    let got = cmd_iget(&["-f".into(), src.to_string(), tmp_str.clone()]).await;
    if let Err(e) = got {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let mut put_args = rsync_transfer_args(opts, dst_checksums.is_some());
    put_args.push(tmp_str);
    put_args.push(dst.to_string());
    let put = cmd_iput(&put_args).await;
    let _ = fs::remove_file(&tmp);
    put
}

async fn ensure_collection(client: &Client, sess: &SessionFile, path: &str) -> Result<()> {
    if list_collection_opt(client, sess, path).await.is_some() {
        return Ok(());
    }
    check_resp(
        client
            .post(format!("{}/v1/collections", sess.endpoint))
            .bearer_auth(&sess.token)
            .json(&CreateCollectionRequest {
                path: path.to_string(),
                parents: true,
            })
            .send()
            .await?,
    )
    .await?;
    Ok(())
}

async fn rsync_remote_coll(
    client: &Client,
    sess: &SessionFile,
    src: &str,
    src_listing: ListCollectionResponse,
    dst: &str,
    opts: &RsyncOpts,
) -> Result<()> {
    ensure_collection(client, sess, dst).await?;
    let dst_listing = list_collection_opt(client, sess, dst).await;
    for obj in src_listing.objects {
        let dst_sums: Option<Vec<String>> = dst_listing.as_ref().and_then(|l| {
            l.objects
                .iter()
                .find(|o| o.name == obj.name)
                .map(replica_sums)
        });
        let src_sums = replica_sums(&obj);
        rsync_remote_object(
            &format!("{src}/{}", obj.name),
            &src_sums,
            &format!("{dst}/{}", obj.name),
            dst_sums.as_deref(),
            opts,
        )
        .await?;
    }
    for sub in src_listing.subcollections {
        let name = sub.rsplit('/').next().unwrap_or(&sub).to_string();
        let sub_src = format!("{src}/{name}");
        let Some(listing) = list_collection_opt(client, sess, &sub_src).await else {
            bail!("cannot list collection {sub_src}");
        };
        Box::pin(rsync_remote_coll(
            client,
            sess,
            &sub_src,
            listing,
            &format!("{dst}/{name}"),
            opts,
        ))
        .await?;
    }
    Ok(())
}

async fn rsync_local_to_remote(
    client: &Client,
    sess: &SessionFile,
    local: &Path,
    remote: &str,
    opts: &RsyncOpts,
) -> Result<()> {
    if local.is_dir() {
        if !opts.recursive {
            bail!("irsync: {} is a directory; use -r", local.display());
        }
        ensure_collection(client, sess, remote).await?;
        let mut entries: Vec<_> = fs::read_dir(local)?.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            Box::pin(rsync_local_to_remote(
                client,
                sess,
                &e.path(),
                &format!("{remote}/{name}"),
                opts,
            ))
            .await?;
        }
        return Ok(());
    }
    if !local.is_file() {
        bail!("irsync local source must be an existing file or directory: {}", local.display());
    }
    let local_hash = sha256_file(local)?;
    let existing = remote_object_checksums(client, sess, remote).await;
    if let Some(sums) = &existing {
        if sums.iter().any(|s| s == &local_hash) {
            return Ok(());
        }
    }
    let mut put_args = rsync_transfer_args(opts, true);
    put_args.push(local.to_string_lossy().into_owned());
    put_args.push(remote.to_string());
    cmd_iput(&put_args).await
}

async fn rsync_remote_to_local(
    client: &Client,
    sess: &SessionFile,
    remote: &str,
    local: &Path,
    opts: &RsyncOpts,
) -> Result<()> {
    if let Some(listing) = list_collection_opt(client, sess, remote).await {
        if !opts.recursive {
            bail!("irsync: {remote} is a collection; use -r");
        }
        fs::create_dir_all(local)?;
        for obj in listing.objects {
            let sums = replica_sums(&obj);
            let lp = local.join(&obj.name);
            if lp.is_file() && sums.contains(&sha256_file(&lp)?) {
                continue;
            }
            cmd_iget(&[
                "-f".into(),
                format!("{remote}/{}", obj.name),
                lp.to_string_lossy().into_owned(),
            ])
            .await?;
        }
        for sub in listing.subcollections {
            let name = sub.rsplit('/').next().unwrap_or(&sub).to_string();
            Box::pin(rsync_remote_to_local(
                client,
                sess,
                &format!("{remote}/{name}"),
                &local.join(&name),
                opts,
            ))
            .await?;
        }
        return Ok(());
    }
    if local.is_file() {
        if let Some(sums) = remote_object_checksums(client, sess, remote).await {
            if sums.contains(&sha256_file(local)?) {
                return Ok(());
            }
        }
    }
    cmd_iget(&["-f".into(), remote.to_string(), local.to_string_lossy().into_owned()]).await
}

async fn cmd_irsync(args: &[String]) -> Result<()> {
    let mut opts = RsyncOpts {
        recursive: false,
        resource: None,
        threads: None,
    };
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-R" | "--resource" if i + 1 < args.len() => {
                opts.resource = Some(args[i + 1].clone());
                i += 2;
            }
            "-N" if i + 1 < args.len() => {
                opts.threads = Some(args[i + 1].clone());
                i += 2;
            }
            // Options with a value that irsync accepts but rods-cli does not use.
            "-X" | "--age" if i + 1 < args.len() => {
                i += 2;
            }
            other if other.starts_with('-') && other.len() > 1 => {
                // Combined short flags such as -rK, -rKv; only -r changes behavior.
                // -K is always honored: iget verifies the catalog checksum.
                if !other.starts_with("--") && other[1..].contains('r') {
                    opts.recursive = true;
                }
                i += 1;
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }
    if pos.len() < 2 {
        bail!("usage: irsync [-rK] [-R resource] [-N threads] <src | i:src> <dst | i:dst>");
    }
    let sess = load_session()?;
    let client = http_client();
    let trim = |p: &str| -> String {
        let t = p.trim_end_matches('/');
        if t.is_empty() { "/".to_string() } else { t.to_string() }
    };
    let src = &pos[0];
    let dst = &pos[1];

    match (src.strip_prefix("i:"), dst.strip_prefix("i:")) {
        (None, Some(remote_dst)) => {
            let remote = trim(&resolve_logical_path(remote_dst, &sess));
            rsync_local_to_remote(&client, &sess, Path::new(&trim(src)), &remote, &opts).await
        }
        (Some(remote_src), None) => {
            let remote = trim(&resolve_logical_path(remote_src, &sess));
            rsync_remote_to_local(&client, &sess, &remote, Path::new(&trim(dst)), &opts).await
        }
        (Some(r_src), Some(r_dst)) => {
            let s = trim(&resolve_logical_path(r_src, &sess));
            let d = trim(&resolve_logical_path(r_dst, &sess));
            if let Some(listing) = list_collection_opt(&client, &sess, &s).await {
                if !opts.recursive {
                    bail!("irsync: {s} is a collection; use -r");
                }
                return rsync_remote_coll(&client, &sess, &s, listing, &d, &opts).await;
            }
            let src_sums = remote_object_checksums(&client, &sess, &s)
                .await
                .ok_or_else(|| anyhow!("data object not found: {s}"))?;
            // Target may be an existing collection: copy into it under the same name.
            let d = if list_collection_opt(&client, &sess, &d).await.is_some() {
                format!("{d}/{}", s.rsplit('/').next().unwrap_or(&s))
            } else {
                d
            };
            let dst_sums = remote_object_checksums(&client, &sess, &d).await;
            rsync_remote_object(&s, &src_sums, &d, dst_sums.as_deref(), &opts).await
        }
        (None, None) => bail!("irsync requires at least one iRODS path prefixed with 'i:'"),
    }
}

async fn print_tree_recursive(
    client: &Client,
    sess: &SessionFile,
    path: &str,
    prefix: &str,
    depth: usize,
    max_depth: Option<usize>,
    collections_only: bool,
) -> Result<(usize, usize)> {
    if max_depth.is_some_and(|m| depth >= m) {
        return Ok((0, 0));
    }
    let listing: ListCollectionResponse = check_resp(
        client
            .get(format!("{}/v1/collections/list", sess.endpoint))
            .bearer_auth(&sess.token)
            .query(&[("path", path)])
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;

    let mut entries: Vec<(bool, String, String)> = Vec::new();
    for c in listing.subcollections {
        let label = c.rsplit('/').next().unwrap_or(&c).to_string();
        entries.push((true, label, c));
    }
    if !collections_only {
        for o in listing.objects {
            entries.push((false, o.name, String::new()));
        }
    }

    let mut coll_cnt = 0usize;
    let mut obj_cnt = 0usize;
    let total = entries.len();
    for (idx, (is_coll, label, full_path)) in entries.into_iter().enumerate() {
        let is_last = idx + 1 == total;
        let branch = if is_last { "└── " } else { "├── " };
        let child_prefix = if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}│   ")
        };
        if is_coll {
            coll_cnt += 1;
            println!("{prefix}{branch}{label}/");
            let (sc, so) = Box::pin(print_tree_recursive(
                client,
                sess,
                &full_path,
                &child_prefix,
                depth + 1,
                max_depth,
                collections_only,
            ))
            .await?;
            coll_cnt += sc;
            obj_cnt += so;
        } else {
            obj_cnt += 1;
            println!("{prefix}{branch}{label}");
        }
    }
    Ok((coll_cnt, obj_cnt))
}

async fn cmd_itree(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut max_depth: Option<usize> = None;
    let mut collections_only = false;
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-L" if i + 1 < args.len() => {
                max_depth = Some(args[i + 1].parse().context("invalid -L depth")?);
                i += 2;
            }
            "-c" => {
                collections_only = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                i += 1;
            }
            other => {
                target = Some(other.to_string());
                i += 1;
            }
        }
    }
    let root = target
        .map(|t| resolve_logical_path(&t, &sess))
        .unwrap_or_else(|| current_collection(&sess));
    println!("{root}");
    let client = http_client();
    let (colls, objs) =
        print_tree_recursive(&client, &sess, &root, "", 0, max_depth, collections_only).await?;
    println!("\n{colls} collections, {objs} data objects");
    Ok(())
}

async fn cmd_isysmeta(args: &[String]) -> Result<()> {
    if args.len() < 2 {
        bail!("usage: isysmeta <ls <path> | mod <path> <datatype|comment|expiry> <value>>");
    }
    let sess = load_session()?;
    let client = http_client();
    match args[0].as_str() {
        "ls" => {
            let logical = resolve_logical_path(&args[1], &sess);
            let info: SysMetaInfo = check_resp(
                client
                    .get(format!("{}/v1/objects/sysmeta", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .query(&[("path", logical.as_str())])
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            println!("object_id: {}", info.object_id);
            println!("logical_path: {}", info.logical_path);
            println!("data_type_name: {}", info.data_type_name);
            println!("comment: {}", info.comment);
            println!("expiry_ts: {}", info.expiry_ts);
            println!("created_at: {}", info.created_at.to_rfc3339());
            println!("modified_at: {}", info.modified_at.to_rfc3339());
        }
        "mod" => {
            if args.len() < 4 {
                bail!("usage: isysmeta mod <path> <datatype|comment|expiry> <value>");
            }
            let logical = resolve_logical_path(&args[1], &sess);
            check_resp(
                client
                    .patch(format!("{}/v1/objects/sysmeta", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .json(&ModifySysMetaRequest {
                        logical_path: logical.clone(),
                        field: args[2].clone(),
                        value: args[3].clone(),
                    })
                    .send()
                    .await?,
            )
            .await?;
            println!("Updated sysmeta '{}' on {logical}", args[2]);
        }
        other => bail!("unsupported isysmeta subcommand: {other} (use ls or mod)"),
    }
    Ok(())
}

async fn cmd_ireg(args: &[String]) -> Result<()> {
    let sess = load_session()?;
    let mut resource: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-R" | "--resource" if i + 1 < args.len() => {
                resource = Some(args[i + 1].clone());
                i += 2;
            }
            other if other.starts_with('-') => {
                i += 1;
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }
    if pos.len() < 2 {
        bail!("usage: ireg [-R resource] <physical_path> <logical_path>");
    }
    let phys = Path::new(&pos[0]);
    let (size_bytes, checksum) = if phys.is_file() {
        let len = fs::metadata(phys)?.len() as i64;
        let hash = sha256_file(phys).ok();
        (len, hash)
    } else {
        (0, None)
    };
    let logical = resolve_logical_path(&pos[1], &sess);
    let client = http_client();
    check_resp(
        client
            .post(format!("{}/v1/objects/register", sess.endpoint))
            .bearer_auth(&sess.token)
            .json(&RegisterObjectRequest {
                physical_path: pos[0].clone(),
                logical_path: logical.clone(),
                resource_name: resource,
                size_bytes,
                checksum,
            })
            .send()
            .await?,
    )
    .await?;
    println!("Registered {} -> {logical}", pos[0]);
    Ok(())
}

async fn cmd_irmtrash() -> Result<()> {
    let sess = load_session()?;
    let trash_coll = format!("/{}/trash/home/{}", sess.zone_name, sess.username);
    let client = http_client();
    // The trash keeps the path below the home, as in iRODS: walk the whole tree.
    let mut pending = vec![trash_coll.clone()];
    let mut removed = 0usize;
    while let Some(coll) = pending.pop() {
        let resp = client
            .get(format!("{}/v1/collections/list", sess.endpoint))
            .bearer_auth(&sess.token)
            .query(&[("path", coll.as_str())])
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND && coll == trash_coll {
            println!("Trash is already empty.");
            return Ok(());
        }
        let listing: ListCollectionResponse = check_resp(resp).await?.json().await?;
        for obj in listing.objects {
            let full = format!("{coll}/{}", obj.name);
            check_resp(
                client
                    .delete(format!("{}/v1/objects", sess.endpoint))
                    .query(&[("path", full.as_str()), ("force", "true")])
                    .bearer_auth(&sess.token)
                    .send()
                    .await?,
            )
            .await?;
            removed += 1;
        }
        pending.extend(listing.subcollections.into_iter().map(|sub| {
            if sub.starts_with('/') {
                sub
            } else {
                format!("{coll}/{sub}")
            }
        }));
    }
    println!("Removed {removed} object(s) from {trash_coll}");
    Ok(())
}

async fn cmd_imiscsvrinfo() -> Result<()> {
    let sess = load_session()?;
    let client = http_client();
    let info: ServerVersionInfo = check_resp(
        client
            .get(format!("{}/v1/version", sess.endpoint))
            .send()
            .await?,
    )
    .await?
    .json()
    .await?;
    let compat = versions_compatible(CLIENT_VERSION, &info.server_version);
    println!("rodsZone={}", info.zone_name);
    println!("relVersion=rods{}", info.irods_compat_version);
    println!("apiVersion={}", info.api_version);
    println!("serverVersion={}", info.server_version);
    println!("clientVersion={CLIENT_VERSION}");
    println!("clientCompatTarget=rods{IRODS_COMPAT_VERSION}");
    println!(
        "versionCompatible={}",
        if compat { "yes" } else { "NO (major.minor mismatch)" }
    );
    Ok(())
}

async fn cmd_ibun(args: &[String]) -> Result<()> {
    let mut create = false;
    let mut extract = false;
    let mut resource: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-c" => {
                create = true;
                i += 1;
            }
            "-x" => {
                extract = true;
                i += 1;
            }
            "-D" if i + 1 < args.len() => {
                i += 2; // tar / gzip / zip data type hint
            }
            "-R" | "--resource" if i + 1 < args.len() => {
                resource = Some(args[i + 1].clone());
                i += 2;
            }
            other if other.starts_with('-') => {
                i += 1;
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }
    if (!create && !extract) || pos.len() < 2 {
        bail!("usage: ibun <-c|-x> [-D tar] [-R resource] <bundle_logical_path> <collection_logical_path>");
    }

    let sess = load_session()?;
    let client = http_client();
    let bundle_path = resolve_logical_path(&pos[0], &sess);
    let coll_path = resolve_logical_path(&pos[1], &sess);
    let work = std::env::temp_dir().join(format!(
        "rods_ibun_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&work)?;
    let archive_file = work.join("bundle.tar.gz");
    let stage_dir = work.join("files");
    fs::create_dir_all(&stage_dir)?;

    let res: Result<()> = async {
        if create {
            let listing: ListCollectionResponse = check_resp(
                client
                    .get(format!("{}/v1/collections/list", sess.endpoint))
                    .bearer_auth(&sess.token)
                    .query(&[("path", coll_path.as_str())])
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            for obj in &listing.objects {
                let src = format!("{coll_path}/{}", obj.name);
                let dst = stage_dir.join(&obj.name);
                cmd_iget(&[src, dst.to_string_lossy().into_owned()]).await?;
            }
            let status = std::process::Command::new("tar")
                .args([
                    "-czf",
                    &archive_file.to_string_lossy(),
                    "-C",
                    &stage_dir.to_string_lossy(),
                    ".",
                ])
                .status()
                .context("failed to invoke system 'tar'")?;
            if !status.success() {
                bail!("tar -czf exited with status {status}");
            }
            let mut put_args = vec!["-f".to_string()];
            if let Some(r) = resource {
                put_args.push("-R".into());
                put_args.push(r);
            }
            put_args.push(archive_file.to_string_lossy().into_owned());
            put_args.push(bundle_path.clone());
            cmd_iput(&put_args).await?;
            println!(
                "Bundled {} object(s) from {coll_path} -> {bundle_path}",
                listing.objects.len()
            );
        } else {
            cmd_iget(&[bundle_path.clone(), archive_file.to_string_lossy().into_owned()]).await?;
            let status = std::process::Command::new("tar")
                .args([
                    "-xzf",
                    &archive_file.to_string_lossy(),
                    "-C",
                    &stage_dir.to_string_lossy(),
                ])
                .status()
                .context("failed to invoke system 'tar'")?;
            if !status.success() {
                bail!("tar -xzf exited with status {status}");
            }
            let _ = cmd_imkdir(&["-p".into(), coll_path.clone()]).await;
            let mut count = 0usize;
            for entry in fs::read_dir(&stage_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    let mut put_args = vec!["-f".to_string()];
                    if let Some(r) = &resource {
                        put_args.push("-R".into());
                        put_args.push(r.clone());
                    }
                    put_args.push(entry.path().to_string_lossy().into_owned());
                    put_args.push(format!("{coll_path}/{fname}"));
                    cmd_iput(&put_args).await?;
                    count += 1;
                }
            }
            println!("Extracted {count} object(s) from {bundle_path} -> {coll_path}");
        }
        Ok(())
    }
    .await;

    let _ = fs::remove_dir_all(&work);
    res
}

fn cmd_ihelp() {
    println!(
        "irods-ng native iCommands (rods-cli {CLIENT_VERSION}, iRODS {IRODS_COMPAT_VERSION} compat):\n\
         \n  Session & Server:\n\
         \n    iinit, ienv, iexit, ipasswd, ipwd, icd, imiscsvrinfo, ihelp\n\
         \n  Data & Collections:\n\
         \n    ils, itree, imkdir, iput, iget, irm [-f|-U], irmtrash, imv, icp, irsync, ichksum, itouch, ireg, ibun, iphybun\n\
         \n  Metadata, ACLs & Queries:\n\
         \n    imeta, isysmeta, ichmod [inherit|noinherit], iquest, iquery\n\
         \n  Replication, Archive & Quotas:\n\
         \n    irepl, itrim, irestore, iquota, iticket\n\
         \n  Rules & Delay Queue:\n\
         \n    irule [-d], iqstat, iqmod, iqdel\n\
         \n  Administration:\n\
         \n    iadmin, igroupadmin, ilsresc, iuserinfo"
    );
}

#[tokio::main]
async fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();
    let invoked = Path::new(&raw_args[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("rods-cli");

    let (cmd, rest): (&str, &[String]) = if invoked == "rods-cli" {
        if raw_args.len() < 2 {
            cmd_ihelp();
            return Ok(());
        }
        (&raw_args[1], &raw_args[2..])
    } else {
        (invoked, &raw_args[1..])
    };
    let _ = INVOKED_CMD.set(cmd.to_string());

    match cmd {
        "iinit" => cmd_iinit(rest).await,
        "ienv" => cmd_ienv(),
        "iexit" => cmd_iexit(),
        "ipasswd" => cmd_ipasswd(rest).await,
        "ipwd" => cmd_ipwd(),
        "icd" => cmd_icd(rest).await,
        "imiscsvrinfo" => cmd_imiscsvrinfo().await,
        "ihelp" | "--help" | "-h" => {
            cmd_ihelp();
            Ok(())
        }
        "iadmin" | "igroupadmin" => cmd_iadmin(rest).await,
        "ilsresc" => {
            let mut lr_args = vec!["lr".to_string()];
            lr_args.extend(rest.iter().cloned());
            cmd_iadmin(&lr_args).await
        }
        "iuserinfo" => cmd_iuserinfo(rest).await,
        "imkdir" => cmd_imkdir(rest).await,
        "ils" => cmd_ils(rest).await,
        "itree" => cmd_itree(rest).await,
        "iput" => cmd_iput(rest).await,
        "iget" => cmd_iget(rest).await,
        "irm" => cmd_irm(rest).await,
        "irmtrash" => cmd_irmtrash().await,
        "imv" => cmd_imv(rest).await,
        "icp" => cmd_icp(rest).await,
        "irsync" => cmd_irsync(rest).await,
        "ichksum" => cmd_ichksum(rest).await,
        "itouch" => cmd_itouch(rest).await,
        "ireg" => cmd_ireg(rest).await,
        "ibun" | "iphybun" => cmd_ibun(rest).await,
        "imeta" => cmd_imeta(rest).await,
        "isysmeta" => cmd_isysmeta(rest).await,
        "iquery" | "iquest" => cmd_iquery(rest).await,
        "ichmod" => cmd_ichmod(rest).await,
        "irepl" => cmd_irepl(rest).await,
        "itrim" => cmd_itrim(rest).await,
        "irestore" => cmd_irestore(rest).await,
        "irule" => cmd_irule(rest).await,
        "iqstat" => cmd_iqstat().await,
        "iqmod" => cmd_iqmod(rest).await,
        "iqdel" => cmd_iqdel(rest).await,
        "iticket" => cmd_iticket(rest).await,
        "iquota" => cmd_iquota(rest).await,
        other => bail!("unknown command: {other} (run 'ihelp' for available commands)"),
    }
}
