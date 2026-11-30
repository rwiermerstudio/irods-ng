//! `iadmin` (also `igroupadmin` and `ilsresc`): resources, users and groups.

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use rods_core::{
    normalize_mover_url, parse_resc_location, CreateGroupRequest, CreateResourceRequest,
    CreateUserRequest, GroupMemberRequest, ModifyResourceRequest, ModifyUserRequest,
    ResourceChildRequest,
};

use crate::api::ApiClient;

/// Administer resources, users and groups.
#[derive(Parser)]
pub struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List resources, or show one
    Lr { name: Option<String> },
    /// Create a resource
    Mkresc {
        name: String,
        kind: String,
        /// `host[:port]:/vault/path [context]` or `<mover_url> <vault_path>`
        location: Vec<String>,
    },
    /// Remove a resource
    Rmresc { name: String },
    /// Modify a resource, or rebalance it
    Modresc {
        name: String,
        /// status|host|mover_url|path|vault_path|type|name|context|rebalance
        field: String,
        #[arg(allow_hyphen_values = true)]
        value: Option<String>,
    },
    /// Add a child to a coordinating resource
    Addchildtoresc { parent: String, child: String },
    /// Remove a child from a coordinating resource
    Rmchildfromresc { parent: String, child: String },
    /// List users, or show one
    Lu { name: Option<String> },
    /// List groups, or the members of one
    Lg { name: Option<String> },
    /// Create a user
    Mkuser {
        username: String,
        #[arg(allow_hyphen_values = true)]
        password: String,
        /// user|admin
        kind: Option<String>,
    },
    /// Modify a user
    Moduser {
        username: String,
        /// password|type
        field: String,
        #[arg(allow_hyphen_values = true)]
        value: String,
    },
    /// Remove a user
    Rmuser { username: String },
    /// Create a group
    Mkgroup { group: String },
    /// Remove a group
    Rmgroup { group: String },
    /// Add a user to a group
    Atg { group: String, username: String },
    /// Remove a user from a group
    Rfg { group: String, username: String },
}

/// `ilsresc [name]`, the same as `iadmin lr [name]`.
#[derive(Parser)]
pub struct IlsrescArgs {
    name: Option<String>,
}

/// The iRODS user type for a principal kind.
pub fn role_name(kind: &str) -> &'static str {
    if kind == "admin" {
        "rodsadmin"
    } else {
        "rodsuser"
    }
}

pub async fn run_ilsresc(args: IlsrescArgs) -> Result<()> {
    let api = ApiClient::from_session()?;
    list_resources(&api, args.name.as_deref()).await
}

pub async fn run(args: Args) -> Result<()> {
    let api = ApiClient::from_session()?;
    match args.cmd {
        Cmd::Lr { name } => list_resources(&api, name.as_deref()).await?,
        Cmd::Mkresc {
            name,
            kind,
            location,
        } => make_resource(&api, name, kind, &location).await?,
        Cmd::Rmresc { name } => {
            api.remove_resource(&name).await?;
            println!("Removed resource '{name}'");
        }
        Cmd::Modresc { name, field, value } => {
            if field.eq_ignore_ascii_case("rebalance") {
                let summary = api.rebalance_resource(&name).await?;
                println!(
                    "Rebalanced '{}': replicated={}, failed={}",
                    summary.resource_name, summary.replicated, summary.failed
                );
                for err in summary.errors {
                    eprintln!("  error: {err}");
                }
                return Ok(());
            }
            let Some(value) = value else {
                bail!("usage: iadmin modresc <name> <status|host|mover_url|path|vault_path|type|name|context|rebalance> [value]");
            };
            let updated = api
                .modify_resource(&name, &ModifyResourceRequest { field, value })
                .await?;
            println!(
                "Modified resource '{}' (kind={}, status={}, mover={}, path={})",
                updated.name, updated.kind, updated.status, updated.mover_url, updated.vault_path
            );
        }
        Cmd::Addchildtoresc { parent, child } => {
            api.add_child_resource(&ResourceChildRequest {
                parent_name: parent.clone(),
                child_name: child.clone(),
            })
            .await?;
            println!("Added child '{child}' to parent '{parent}'");
        }
        Cmd::Rmchildfromresc { parent, child } => {
            api.remove_child_resource(&ResourceChildRequest {
                parent_name: parent.clone(),
                child_name: child.clone(),
            })
            .await?;
            println!("Removed child '{child}' from parent '{parent}'");
        }
        Cmd::Mkuser {
            username,
            password,
            kind,
        } => {
            let kind = kind.unwrap_or_else(|| "user".into());
            api.create_user(&CreateUserRequest {
                username: username.clone(),
                password,
                kind: kind.clone(),
            })
            .await?;
            println!("Created user '{username}' ({kind})");
        }
        Cmd::Mkgroup { group } => {
            api.create_group(&CreateGroupRequest {
                name: group.clone(),
            })
            .await?;
            println!("Created group '{group}'");
        }
        Cmd::Atg { group, username } => {
            api.add_group_member(&GroupMemberRequest {
                group_name: group.clone(),
                username: username.clone(),
            })
            .await?;
            println!("Added '{username}' to group '{group}'");
        }
        Cmd::Rfg { group, username } => {
            api.remove_group_member(&GroupMemberRequest {
                group_name: group.clone(),
                username: username.clone(),
            })
            .await?;
            println!("Removed '{username}' from group '{group}'");
        }
        Cmd::Lu { name } => list_users(&api, name.as_deref()).await?,
        Cmd::Lg { name } => list_groups(&api, name.as_deref()).await?,
        Cmd::Moduser {
            username,
            field,
            value,
        } => {
            let updated = api
                .modify_user(&username, &ModifyUserRequest { field, value })
                .await?;
            println!(
                "Modified user '{}#{}' (kind={})",
                updated.name, updated.zone, updated.kind
            );
        }
        Cmd::Rmuser { username } => {
            api.remove_user(&username).await?;
            println!("Removed user '{username}'");
        }
        Cmd::Rmgroup { group } => {
            api.remove_group(&group).await?;
            println!("Removed group '{group}'");
        }
    }
    Ok(())
}

async fn list_resources(api: &ApiClient, filter: Option<&str>) -> Result<()> {
    let list = api.list_resources().await?;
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
            println!("resc_parent: {}", r.parent_name.as_deref().unwrap_or(""));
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
    Ok(())
}

async fn make_resource(
    api: &ApiClient,
    name: String,
    kind: String,
    location: &[String],
) -> Result<()> {
    let is_coordinating = matches!(
        kind.to_ascii_lowercase().as_str(),
        "passthru" | "random" | "replication" | "roundrobin" | "deferred" | "load_balanced"
    );
    let (mover_url, vault_path) = match location {
        _ if is_coordinating => (String::new(), String::new()),
        // Standard iCommands 4-arg syntax: iadmin mkresc <name> <type> <host[:port]:/vault/path>
        [loc] => {
            let (m, v) = parse_resc_location(loc, "");
            if m.is_empty() || v.is_empty() {
                bail!(
                    "usage: iadmin mkresc <name> <kind> <host[:port]:/vault/path> [context]\n\
                     or:    iadmin mkresc <name> <kind> <mover_url> <vault_path>"
                );
            }
            (m, v)
        }
        // Disambiguate:
        // - Stock iCommands 5-arg: mkresc <name> <type> <host:/vault> <context>
        // - Explicit rods-cli 5-arg: mkresc <name> <type> <mover_url> <vault_path>
        [arg3, arg4, ..] => {
            let looks_like_combined = arg3.contains(":/") && !arg4.starts_with('/');
            if looks_like_combined {
                parse_resc_location(arg3, arg4)
            } else {
                (normalize_mover_url(arg3), arg4.clone())
            }
        }
        [] => bail!(
            "usage: iadmin mkresc <name> <kind> <host[:port]:/vault/path> [context]\n\
             or:    iadmin mkresc <name> <kind> <mover_url> <vault_path>"
        ),
    };
    let created = api
        .create_resource(&CreateResourceRequest {
            name,
            kind,
            mover_url,
            vault_path,
        })
        .await?;
    if created.mover_url.is_empty() {
        println!("Created resource '{}' ({})", created.name, created.kind);
    } else {
        println!(
            "Created resource '{}' ({}) -> {} ({})",
            created.name, created.kind, created.mover_url, created.vault_path
        );
    }
    Ok(())
}

async fn list_users(api: &ApiClient, filter: Option<&str>) -> Result<()> {
    let users = api.list_users().await?;
    let mut matched = false;
    for u in users {
        if let Some(target) = filter {
            if u.name != target {
                continue;
            }
            matched = true;
            println!("user_id: {}", u.principal_id);
            println!("user_name: {}#{}", u.name, u.zone);
            println!("user_type_name: {}", role_name(&u.kind));
            continue;
        }
        println!("{}#{} ({})", u.name, u.zone, role_name(&u.kind));
    }
    if let Some(target) = filter {
        if !matched {
            bail!("user not found: {target}");
        }
    }
    Ok(())
}

async fn list_groups(api: &ApiClient, filter: Option<&str>) -> Result<()> {
    let groups = api.list_groups().await?;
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
    Ok(())
}
