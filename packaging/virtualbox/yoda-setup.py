#!/usr/bin/env python3
"""Idempotent Yoda bootstrap and periodic jobs for the irods-ng appliance.

This is the irods-ng counterpart of the Yoda Ansible roles `yoda_rulesets` and `yoda_test`:
everything is done through the iRODS wire protocol (python-irodsclient, PAM over TLS) and the
stock, unmodified Yoda rules, exactly like on a stock iRODS + Yoda server.

  yoda-setup.py bootstrap   create group-manager privilege groups, Yoda system collections,
                            metadata schemas, terms, licenses, file format lists, templates,
                            configuration AVUs, and the Yoda demo groups and memberships
  yoda-setup.py jobs        run the periodic Yoda jobs that cron runs on a stock server
                            (copy-to-vault, revisions, embargo lifting, publications)
  yoda-setup.py irule ...   iRODS `irule` compatible client, used by the stock Yoda
                            msiExecCmd scripts (tools/admin/*.sh) that call
                            `irule -r <instance> -F <file.r> '*arg="value"' ...`

Both commands can be run any number of times.  The rodsadmin password is read from the
systemd credential `admin_password` ($CREDENTIALS_DIRECTORY/admin_password) or --password-file.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import io
import json
import os
import ssl
import subprocess
import sys
import time
from typing import Dict, Iterable, List, Optional, Tuple

from irods.column import Criterion
from irods.exception import CollectionDoesNotExist, DataObjectDoesNotExist, iRODSException
from irods.meta import iRODSMeta
from irods.models import Group, User
from irods.rule import Rule
from irods.session import iRODSSession

IRL = "irods_rule_engine_plugin-irods_rule_language-instance"

# --- Demo data (subset of the Yoda development test data, roles/yoda_test/defaults/main.yml) --
SCHEMAS_ACTIVE = {
    "core-0", "core-1", "core-2", "dag-0", "default-0", "default-1", "default-2", "default-3",
    "epos-msl-0", "epos-msl-1", "hptlab-0", "hptlab-1", "teclab-0", "teclab-1", "vollmer-0",
}

# (group, category, subcategory, schema_id, data classification)
DEMO_GROUPS: List[Tuple[str, str, str, str, str]] = [
    ("datamanager-test-automation", "test-automation", "test-automation", "", ""),
    ("research-initial", "test-automation", "initial", "", "unspecified"),
    ("research-initial1", "test-automation", "initial", "", "unspecified"),
    ("research-revisions", "test-automation", "initial", "", "unspecified"),
    ("research-core-2", "test-automation", "metadata-schemas", "core-2", "unspecified"),
    ("research-default-3", "test-automation", "metadata-schemas", "default-3", "unspecified"),
    ("research-smoke-test", "test-automation", "smoke-test", "default-3", "unspecified"),
    ("deposit-pilot", "test-automation", "data-archive-geo", "dag-0", "unspecified"),
]

# (group, user, role)
DEMO_MEMBERS: List[Tuple[str, str, str]] = [
    ("priv-category-add", "functionaladminpriv", "manager"),
    ("priv-category-add", "functionaladmincategory", "manager"),
    ("priv-group-add", "functionaladminpriv", "manager"),
    ("priv-group-add", "functionaladmingroup", "manager"),
    ("priv-admin", "functionaladminpriv", "manager"),
    ("research-initial", "viewer", "reader"),
    ("research-initial", "researcher", "normal"),
    ("research-initial", "groupmanager", "manager"),
    ("research-initial", "functionaladminpriv", "manager"),
    ("research-initial1", "viewer", "reader"),
    ("research-initial1", "researcher", "normal"),
    ("research-initial1", "groupmanager", "manager"),
    ("research-initial1", "functionaladminpriv", "manager"),
    ("research-revisions", "viewer", "reader"),
    ("research-revisions", "researcher", "normal"),
    ("research-revisions", "groupmanager", "manager"),
    ("research-revisions", "functionaladminpriv", "manager"),
    ("datamanager-test-automation", "datamanager", "normal"),
    ("datamanager-test-automation", "functionaladminpriv", "manager"),
    ("research-core-2", "researcher", "normal"),
    ("research-core-2", "functionaladminpriv", "manager"),
    ("research-default-3", "researcher", "normal"),
    ("research-default-3", "functionaladminpriv", "manager"),
    ("research-smoke-test", "researcher", "normal"),
    ("research-smoke-test", "datamanager", "manager"),
    ("research-smoke-test", "functionaladminpriv", "manager"),
    ("deposit-pilot", "viewer", "normal"),
    ("deposit-pilot", "researcher", "normal"),
    ("deposit-pilot", "functionaladminpriv", "manager"),
]

# Configuration AVUs on /<zone>/yoda (yoda_rulesets role)
SYSTEM_AVUS = {
    "org_datacite_prefix": "10.5072",
    "org_yoda_instance": "irods-ng",
    "org_moai_host": "localhost",
    "org_random_id_length": "6",
    "org_yoda_prefix": "YODA",
    "org_public_vhost": "localhost",
    "org_public_host": "localhost",
    "org_davrods_vhost": "localhost:8446",
    "org_davrods_anonymous_vhost": "localhost:8446",
}


def log(msg: str) -> None:
    print(f"[yoda-setup] {msg}", flush=True)


def read_password(path: Optional[str]) -> str:
    if not path:
        cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
        if not cred_dir:
            sys.exit("no --password-file given and $CREDENTIALS_DIRECTORY is not set")
        path = os.path.join(cred_dir, "admin_password")
    with open(path, encoding="utf-8") as f:
        return f.read().strip("\r\n")


def connect(host: str, port: int, zone: str, user: str, password: str) -> iRODSSession:
    ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    last: Optional[Exception] = None
    for _ in range(30):
        try:
            sess = iRODSSession(
                host=host, port=port, user=user, password=password, zone=zone,
                authentication_scheme="pam_password",
                irods_client_server_negotiation="request_server_negotiation",
                irods_client_server_policy="CS_NEG_REQUIRE",
                irods_encryption_key_size=32, irods_encryption_salt_size=8,
                irods_encryption_num_hash_rounds=16, irods_encryption_algorithm="AES-256-CBC",
                irods_ssl_verify_server="none", ssl_context=ctx,
                application_name="yoda-setup",
            )
            with sess.pool.get_connection():
                pass
            return sess
        except Exception as e:  # noqa: BLE001 - server may still be starting
            last = e
            time.sleep(2)
    raise SystemExit(f"cannot connect to irods-ng at {host}:{port} as {user}: {last!r}")


def _assignments(params: Dict[str, str]) -> str:
    return "".join(f"{k} = {v};\n" for k, v in params.items() if k.startswith("*") and v not in (None, ""))


def run_rule(sess: iRODSSession, body: str, params: Optional[Dict[str, str]] = None,
             rule_file: Optional[str] = None) -> str:
    """Execute a rule like `irule` does.

    irods-ng only receives the rule text of EXEC_MY_RULE (not the separate input parameter
    array that stock iRODS also accepts), so input parameters -- the INPUT line of a .r file
    plus any overrides -- are inlined as assignments at the start of the (main) rule body.
    """
    params = dict(params or {})
    if rule_file:
        with open(rule_file, encoding="utf-8") as f:
            lines = f.read().splitlines()
        merged: Dict[str, str] = {}
        code: List[str] = []
        for line in lines:
            low = line.strip().lower()
            if low.startswith("input"):
                rest = line.strip()[5:].strip()
                if rest.lower() != "null":
                    for pair in rest.split(","):
                        if "=" in pair:
                            k, v = pair.split("=", 1)
                            merged[k.strip()] = v.strip()
            elif low.startswith("output"):
                continue
            else:
                code.append(line)
        merged.update(params)
        text = "\n".join(code)
        brace = text.find("{")
        if brace >= 0 and merged:
            text = text[: brace + 1] + "\n" + _assignments(merged) + text[brace + 1:]
        r = Rule(sess, instance_name=IRL, rule_file=io.StringIO(text + "\nOUTPUT ruleExecOut\n"),
                 output="ruleExecOut")
    else:
        r = Rule(sess, instance_name=IRL, body=_assignments(params) + body, params={},
                 output="ruleExecOut")
    out = r.execute()
    try:
        buf = out.MsParam_PI[0].inOutStruct.stdoutBuf.buf
        return (buf or b"").rstrip(b"\x00").decode("utf-8", errors="replace")
    except (AttributeError, IndexError):
        return ""


def q(s: str) -> str:
    """Quote a value as an iRODS rule language string literal parameter."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


# --- small idempotent helpers -----------------------------------------------------------------

def coll_exists(sess: iRODSSession, path: str) -> bool:
    try:
        sess.collections.get(path)
        return True
    except CollectionDoesNotExist:
        return False


def ensure_coll(sess: iRODSSession, path: str) -> None:
    if not coll_exists(sess, path):
        log(f"creating collection {path}")
        sess.collections.create(path, recurse=True)


def data_checksum(sess: iRODSSession, path: str) -> Optional[str]:
    try:
        with sess.data_objects.open(path, "r") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except (DataObjectDoesNotExist, iRODSException):
        return None


def sync_file(sess: iRODSSession, local: str, remote: str, resource: str) -> bool:
    """Upload `local` to `remote` unless the content is already identical."""
    with open(local, "rb") as f:
        data = f.read()
    if data_checksum(sess, remote) == hashlib.sha256(data).hexdigest():
        return False
    log(f"uploading {remote}")
    if not sess.data_objects.exists(remote):
        sess.data_objects.create(remote, resource=resource)
    with sess.data_objects.open(remote, "w", **{"destRescName": resource}) as f:
        f.write(data)
    return True


def sync_dir(sess: iRODSSession, local_dir: str, remote_dir: str, resource: str) -> None:
    ensure_coll(sess, remote_dir)
    for root, _dirs, files in os.walk(local_dir):
        rel = os.path.relpath(root, local_dir)
        target = remote_dir if rel == "." else f"{remote_dir}/{rel}"
        ensure_coll(sess, target)
        for name in sorted(files):
            sync_file(sess, os.path.join(root, name), f"{target}/{name}", resource)


def set_coll_avu(sess: iRODSSession, path: str, attr: str, value: str) -> None:
    coll = sess.collections.get(path)
    current = [m for m in coll.metadata.get_all(attr)]
    if [m.value for m in current] == [value]:
        return
    for m in current:
        coll.metadata.remove(m)
    coll.metadata.add(attr, value)


def set_user_avu(sess: iRODSSession, name: str, attr: str, value: str) -> None:
    current = [m.value for m in sess.metadata.get(User, name) if m.name == attr]
    if current == [value]:
        return
    for v in current:
        sess.metadata.remove(User, name, iRODSMeta(attr, v))
    sess.metadata.add(User, name, iRODSMeta(attr, value))


def list_groups(sess: iRODSSession) -> Dict[str, List[str]]:
    """{group name: [member user names]} (users only, like Yoda's uuGroupGetMembers)."""
    groups: Dict[str, List[str]] = {}
    for row in sess.query(User.name).filter(Criterion("=", User.type, "rodsgroup")):
        if row[User.name]:
            groups.setdefault(row[User.name], [])
    for name in groups:
        q_ = (sess.query(User.name)
              .filter(Criterion("!=", User.type, "rodsgroup"))
              .filter(Criterion("=", Group.name, name)))
        groups[name] = sorted({r[User.name] for r in q_})
    return groups


def is_member(groups: Dict[str, List[str]], group: str, user: str) -> bool:
    """Yoda keeps readers of research-X in the separate group read-X."""
    if user in groups.get(group, []):
        return True
    if group.startswith("research-"):
        return user in groups.get("read-" + group[len("research-"):], [])
    return False


def current_role(sess: iRODSSession, groups: Dict[str, List[str]], group: str, user: str, zone: str) -> str:
    if group.startswith("research-") and user in groups.get("read-" + group[len("research-"):], []):
        return "reader"
    if user not in groups.get(group, []):
        return ""
    managers = {m.value for m in sess.metadata.get(User, group) if m.name == "manager"}
    return "manager" if f"{user}#{zone}" in managers or user in managers else "normal"


# --- bootstrap --------------------------------------------------------------------------------

def bootstrap(sess: iRODSSession, zone: str, ruleset_dir: str, resource: str, admin: str) -> None:
    yoda = f"/{zone}/yoda"

    # 0. 'public' group: on stock iRODS every user is implicitly a member; Yoda grants
    #    read access on system collections to it.
    groups = list_groups(sess)
    if "public" not in groups:
        log("creating group public")
        sess.groups.create("public")
        groups["public"] = []
    for row in sess.query(User.name).filter(Criterion("!=", User.type, "rodsgroup")):
        if row[User.name] and row[User.name] not in groups["public"]:
            sess.groups.addmember("public", row[User.name])

    # 1. Group-manager privilege groups (tools/group-manager-setup.sh)
    groups = list_groups(sess)
    for g in ("priv-group-add", "priv-category-add", "priv-admin"):
        if g not in groups:
            log(f"creating privilege group {g}")
            sess.groups.create(g)
            groups[g] = []
        if admin not in groups[g]:
            sess.groups.addmember(g, admin)
        for attr, val in (("manager", f"{admin}#{zone}"), ("category", "System"),
                          ("subcategory", "Privileges"), ("description", ".")):
            set_user_avu(sess, g, attr, val)

    # 2. Yoda system collections (tools/create-system-collections.r)
    if not coll_exists(sess, yoda) or not coll_exists(sess, f"{yoda}/revisions"):
        out = run_rule(sess, "", {"*enableRevisions": "1"},
                       rule_file=os.path.join(ruleset_dir, "tools", "create-system-collections.r"))
        log(out.strip() or "create-system-collections.r done")
    for sub in ("publication", "flags"):
        ensure_coll(sess, f"{yoda}/{sub}")

    # 3. Metadata schemas, incl. 'default' (copy of the default schema)
    schemas_root = os.path.join(ruleset_dir, "schemas")
    ensure_coll(sess, f"{yoda}/schemas")
    default_schema = "default-3"
    names = sorted(d for d in os.listdir(schemas_root) if os.path.isdir(os.path.join(schemas_root, d)))
    for name in names:
        sync_dir(sess, os.path.join(schemas_root, name), f"{yoda}/schemas/{name}", resource)
        set_coll_avu(sess, f"{yoda}/schemas/{name}", "org_schema_user_selectable",
                     "True" if name in SCHEMAS_ACTIVE else "False")
    sync_dir(sess, os.path.join(schemas_root, default_schema), f"{yoda}/schemas/default", resource)
    set_coll_avu(sess, f"{yoda}/schemas/default", "org_schema_user_selectable", "True")

    # 4. Terms, licenses, preservable file format lists, landing page templates
    for sub in ("terms", "licenses", "file_formats", "templates"):
        local = os.path.join(ruleset_dir, sub)
        if os.path.isdir(local):
            sync_dir(sess, local, f"{yoda}/{sub}", resource)
    # (ACLs on these collections are set by provision-rocky9.sh with rods-cli `ichmod -r`.)

    # 5. Configuration AVUs on the system collection
    for attr, val in SYSTEM_AVUS.items():
        set_coll_avu(sess, yoda, attr, val)

    # 6. Demo groups through the stock Yoda group manager rules (creates research-*/vault-*
    #    groups, collections, ACLs and group metadata exactly like the portal's group manager)
    groups = list_groups(sess)
    for name, category, subcategory, schema_id, classification in DEMO_GROUPS:
        if name in groups:
            continue
        log(f"creating Yoda group {name}")
        out = run_rule(
            sess,
            "uuGroupAdd(*groupName, *category, *subcategory, *schema_id, *expiration_date, "
            "*description, *dataClassification, *co_identifier, *sram_co, *status, *message); "
            'writeLine("stdout", "*status *message");',
            {
                "*groupName": q(name), "*category": q(category), "*subcategory": q(subcategory),
                "*schema_id": q(schema_id), "*expiration_date": q(""),
                "*description": q("Demo group created by the irods-ng provisioning"),
                "*dataClassification": q(classification), "*co_identifier": q(""), "*sram_co": q(""),
            },
        )
        log(f"  uuGroupAdd {name}: {out.strip()}")

    # 7. Group memberships and roles (uuGroupUserAdd / uuGroupUserChangeRole)
    groups = list_groups(sess)
    for group, user, role in DEMO_MEMBERS:
        if group not in groups:
            log(f"warning: group {group} missing; skipping member {user}")
            continue
        if not is_member(groups, group, user):
            out = run_rule(
                sess,
                "uuGroupUserAdd(*groupName, *user, *status, *message); writeLine(\"stdout\", \"*status *message\");",
                {"*groupName": q(group), "*user": q(user)},
            )
            log(f"  add {user} to {group}: {out.strip()}")
            groups = list_groups(sess)
        if current_role(sess, groups, group, user, zone) == role:
            continue
        out = run_rule(
            sess,
            "uuGroupUserChangeRole(*groupName, *user, *role, *status, *message); writeLine(\"stdout\", \"*status *message\");",
            {"*groupName": q(group), "*user": q(user), "*role": q(role)},
        )
        status = out.strip().split(" ", 1)[0] if out.strip() else ""
        if status not in ("", "0") and "already has this role" not in out:
            log(f"  warning: set role {role} for {user} in {group}: {out.strip()}")

    # 8. Verify the result
    groups = list_groups(sess)
    missing = [g for g, *_ in DEMO_GROUPS if g not in groups]
    missing += [f"vault-{g[len('research-'):]}" for g, *_ in DEMO_GROUPS
                if g.startswith("research-") and f"vault-{g[len('research-'):]}" not in groups]
    missing_members = [f"{u}@{g}" for g, u, _ in DEMO_MEMBERS if g in groups and not is_member(groups, g, u)]
    if missing or missing_members:
        raise SystemExit(f"bootstrap incomplete: missing groups {missing}, members {missing_members}")
    log("bootstrap complete")


# --- periodic jobs ----------------------------------------------------------------------------

def jobs(sess: iRODSSession, ruleset_dir: str) -> None:
    tools = os.path.join(ruleset_dir, "tools")
    for script in ("copy-to-vault.r", "lift-embargos.r", "process-publication.r"):
        path = os.path.join(tools, script)
        if not os.path.exists(path):
            continue
        try:
            out = run_rule(sess, "", rule_file=path)
            if out.strip():
                log(f"{script}: {out.strip()}")
        except iRODSException as e:
            log(f"{script} failed: {e!r}")
    try:
        out = run_rule(
            sess,
            "uuRevisionBatch(*verbose, *balance_id_min, *balance_id_max, *batch_size_limit, *dry_run);",
            {"*verbose": "0", "*balance_id_min": "1", "*balance_id_max": "64",
             "*batch_size_limit": "1000", "*dry_run": "0"},
        )
        if out.strip():
            log(f"revisions: {out.strip()}")
    except iRODSException as e:
        log(f"revision batch failed: {e!r}")


def irule_main(argv: List[str], host: str, port: int, zone: str, user: str, password: str) -> int:
    """Minimal iRODS `irule` (rule file or inline rule, -r/-F, *key=value overrides)."""
    rule_file: Optional[str] = None
    pos: List[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-r", "--rule-engine-plugin-instance") and i + 1 < len(argv):
            i += 2
            continue
        if a == "-F" and i + 1 < len(argv):
            rule_file = argv[i + 1]
            i += 2
            continue
        if a in ("-s", "-t", "-v", "-l"):
            i += 1
            continue
        pos.append(a)
        i += 1
    sess = connect(host, port, zone, user, password)
    try:
        if rule_file:
            params: Dict[str, str] = {}
            for p in pos:
                if p.startswith("*") and "=" in p:
                    k, v = p.split("=", 1)
                    params[k] = v
            out = run_rule(sess, "", params, rule_file=rule_file)
        else:
            if not pos:
                print("usage: irule [-r instance] (-F file.r [*k=v ...] | rule_text input output)", file=sys.stderr)
                return 2
            params = {}
            if len(pos) > 1 and pos[1].strip() not in ("", "null"):
                for pair in pos[1].split("%"):
                    if "=" in pair:
                        k, v = pair.split("=", 1)
                        params[k.strip()] = v.strip()
            out = run_rule(sess, pos[0], params)
        if out:
            sys.stdout.write(out if out.endswith("\n") else out + "\n")
        return 0
    except iRODSException as e:
        print(f"irule: {e!r}", file=sys.stderr)
        return 1
    finally:
        sess.cleanup()


def refresh_cli_session(zone: str, user: str, password: str) -> None:
    """Keep an iCommands (rods-cli) login for the service account.

    The Yoda ruleset shells out to iCommands such as `irsync` (copy to vault / research),
    exactly as it does on stock iRODS where the service account is iinit'ed as rods.
    rods-cli sessions expire after a day, so renew it when it is close to expiry.
    """
    home = os.environ.get("HOME") or "/var/lib/irods-ng"
    sess_file = os.path.join(home, ".irods", "rods_ng_session.json")
    try:
        with open(sess_file, encoding="utf-8") as f:
            data = json.load(f)
        if data.get("username") == user and int(data.get("expires_at", 0)) > time.time() + 6 * 3600:
            return
    except (OSError, ValueError):
        pass
    proc = subprocess.run(
        ["/usr/local/bin/iinit", "--endpoint", "http://127.0.0.1:8080", "--zone", zone, "--user", user],
        input=password + "\n", capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        log(f"iinit for the service account failed: {proc.stderr.strip()}")


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "irule":
        zone = os.environ.get("RODS_ZONE_NAME", "tempZone")
        sys.exit(irule_main(sys.argv[2:], "127.0.0.1", 1247, zone, "rods", read_password(None)))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["bootstrap", "jobs"])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=1247)
    ap.add_argument("--zone", default="tempZone")
    ap.add_argument("--user", default="rods")
    ap.add_argument("--password-file")
    ap.add_argument("--resource", default="irodsResc")
    ap.add_argument("--ruleset-dir", default="/opt/irods-ng/yoda-ruleset")
    args = ap.parse_args()

    password = read_password(args.password_file)
    if args.command == "jobs":
        # Never run two job batches at the same time.
        lock = open(os.path.join(os.environ.get("TMPDIR", "/tmp"), "yoda-jobs.lock"), "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log("another job run is active; exiting")
            return
    sess = connect(args.host, args.port, args.zone, args.user, password)
    refresh_cli_session(args.zone, args.user, password)
    try:
        if args.command == "bootstrap":
            bootstrap(sess, args.zone, args.ruleset_dir, args.resource, args.user)
        else:
            jobs(sess, args.ruleset_dir)
    finally:
        sess.cleanup()


if __name__ == "__main__":
    main()
