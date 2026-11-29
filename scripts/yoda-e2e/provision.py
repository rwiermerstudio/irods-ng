#!/usr/bin/env python3
"""Provision a Yoda test environment on irods-ng, the way Yoda's Ansible does it.

Replays, over the native iRODS protocol (python-irodsclient, port 1247), what the
`yoda_rulesets` and `yoda_test` roles of github.com/UtrechtUniversity/yoda do on a
stock iRODS server: privilege groups (tools/group-manager-setup.sh), system
collections (tools/create-system-collections.r), metadata schemas, terms,
licenses, templates, file formats, the test users, groups (via the ruleset's own
uuGroupAdd / uuGroupUserAdd / uuGroupUserChangeRole rules) and test data.

Users, groups and test data are read from the Yoda Ansible checkout
(roles/yoda_test/defaults/main.yml), so the environment matches what Yoda's own
test suite expects.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
import time

import yaml
from irods.access import iRODSAccess
from irods.exception import CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME, iRODSException
from irods.rule import Rule
from irods.session import iRODSSession

IRL = "irods_rule_engine_plugin-irods_rule_language-instance"
FAILURES: list[str] = []


def step(msg: str) -> None:
    print(f"  - {msg}", flush=True)


def soft(what: str, fn, *a, **kw):
    """Run fn; record failures instead of aborting (like Ansible `ignore_errors`)."""
    try:
        return fn(*a, **kw)
    except CATALOG_ALREADY_HAS_ITEM_BY_THAT_NAME:
        return None
    except Exception as e:  # noqa: BLE001
        msg = f"{what}: {type(e).__name__}: {e}"
        FAILURES.append(msg)
        print(f"    ! {msg}", flush=True)
        return None


def session(env_file: str, user: str, password: str) -> iRODSSession:
    with open(env_file) as f:
        env = json.load(f)
    env["irods_user_name"] = user
    import ssl
    ctx = ssl.create_default_context(cafile=env["irods_ssl_ca_certificate_file"])
    return iRODSSession(
        host=env["irods_host"], port=env["irods_port"], user=user, zone=env["irods_zone_name"],
        password=password, authentication_scheme="pam_password", ssl_context=ctx,
        **{k: v for k, v in env.items() if k.startswith("irods_") and k not in (
            "irods_host", "irods_port", "irods_user_name", "irods_zone_name", "irods_authentication_scheme")},
    )


# irule passes INPUT parameters in the MsParamArray of ExecMyRuleInp. If the server
# ignores them, we fall back to binding them inside the rule body, so the rest of the
# provisioning still runs the stock Yoda rules (and the gap is reported).
INLINE_PARAMS = False


def _stdout(out) -> str:
    try:
        buf = out.MsParam_PI[0].inOutStruct.stdoutBuf.buf
    except Exception:  # noqa: BLE001
        return ""
    if isinstance(buf, bytes):
        return buf.rstrip(b"\0").decode(errors="replace")
    return str(buf or "")


def _inline(body: str, params: dict[str, str]) -> str:
    assigns = "".join(f" {k} = {v};" for k, v in params.items())
    i = body.index("{")
    return body[:i + 1] + assigns + body[i + 1:]


def _exec(s: iRODSSession, body: str, params: dict[str, str]) -> str:
    if INLINE_PARAMS and params:
        body, params = _inline(body, params), {}
    r = Rule(s, instance_name=IRL, body=body, params=params or {"*dummy": '""'}, output="ruleExecOut")
    return _stdout(r.execute())


def probe_rule_params(s: iRODSSession) -> bool:
    global INLINE_PARAMS
    out = _exec(s, 'probe { writeLine("stdout", "p=*probe"); }', {"*probe": '"bound"'})
    if "p=bound" in out:
        return True
    INLINE_PARAMS = True
    msg = ("irule INPUT parameters (ExecMyRuleInp MsParamArray) are ignored by irods-ng: "
           f"probe printed {out.strip()!r}; binding them inside the rule body instead")
    FAILURES.append(msg)
    print(f"    ! {msg}", flush=True)
    return False


def can_login(env_file: str, user: str, password: str) -> bool:
    try:
        with session(env_file, user, password) as us:
            us.users.get(user)  # forces connect + PAM auth
        return True
    except Exception:  # noqa: BLE001
        return False


def http_set_password(ctrl_url: str, admin_pw: str, user: str, password: str) -> None:
    import requests
    s = requests.Session()
    s.trust_env = False
    tok = s.post(f"{ctrl_url}/v1/auth/login", json={"username": "rods", "password": admin_pw,
                                                    "zone_name": "tempZone"}, timeout=30).json()["token"]
    r = s.patch(f"{ctrl_url}/v1/users/{user}", json={"field": "password", "value": password},
                headers={"Authorization": f"Bearer {tok}"}, timeout=30)
    r.raise_for_status()


def run_rule(s: iRODSSession, body: str, params: dict[str, str] | None = None) -> str:
    return _exec(s, body, {k: f'"{v}"' for k, v in (params or {}).items()})


def run_rule_file(s: iRODSSession, path: str, params: dict[str, str] | None = None) -> str:
    """irule -F <file> [*k=v ...]: rule body + INPUT defaults overridden by params."""
    import re
    with open(path) as f:
        text = f.read()
    lines = [ln for ln in text.splitlines() if not ln.startswith("#!")]
    inputs: dict[str, str] = {}
    body_lines = []
    for ln in lines:
        m = re.match(r"^\s*INPUT\s+(.*)$", ln, re.I)
        if m:
            for part in m.group(1).split(","):
                part = part.strip()
                if part and part.lower() != "null" and "=" in part:
                    k, v = part.split("=", 1)
                    inputs[k.strip()] = v.strip()
            continue
        if re.match(r"^\s*OUTPUT\s+", ln, re.I):
            continue
        body_lines.append(ln)
    inputs.update(params or {})
    return _exec(s, "\n".join(body_lines), inputs)


def ensure_coll(s: iRODSSession, path: str) -> None:
    if not s.collections.exists(path):
        s.collections.create(path, recurse=True)


def put_tree(s: iRODSSession, local: str, remote: str, resc: str) -> None:
    """iput -r / irsync -r equivalent."""
    ensure_coll(s, remote)
    for name in sorted(os.listdir(local)):
        lp = os.path.join(local, name)
        rp = f"{remote}/{name}"
        if os.path.isdir(lp):
            put_tree(s, lp, rp, resc)
        else:
            s.data_objects.put(lp, rp, **{"forceFlag": "", "destRescName": resc})


CTRL_URL = ""
ADMIN_PW = ""
_REPORTED: set[str] = set()


def report_once(key: str, msg: str) -> None:
    if key not in _REPORTED:
        _REPORTED.add(key)
        FAILURES.append(msg)
        print(f"    ! {msg}", flush=True)


def _http() -> tuple:
    import requests
    h = requests.Session()
    h.trust_env = False
    tok = h.post(f"{CTRL_URL}/v1/auth/login", json={"username": "rods", "password": ADMIN_PW,
                                                    "zone_name": "tempZone"}, timeout=30).json()["token"]
    return h, {"Authorization": f"Bearer {tok}"}


def http_acl(path: str, who: str, perm: str, recursive: bool) -> None:
    h, hdr = _http()
    r = h.post(f"{CTRL_URL}/v1/acls", json={"path": path, "principal": who, "permission": perm,
                                           "recursive": recursive}, headers=hdr, timeout=60)
    r.raise_for_status()


def _has_perm(s: iRODSSession, obj, who: str) -> bool:
    return any(a.user_name == who for a in s.acls.get(obj))


def acl(s: iRODSSession, perm: str, who: str, path: str, recursive: bool = True, admin: bool = True) -> None:
    """ichmod [-r] [-M] perm who path, with fallbacks for gaps (reported once each)."""
    if perm in ("inherit", "noinherit"):
        try:
            s.acls.set(iRODSAccess(perm, path, "", ""), recursive=recursive, admin=admin)
            return
        except iRODSException as e:
            report_once("inherit", f"`ichmod {'-r ' if recursive else ''}inherit <coll>` over the native protocol "
                        f"fails with {type(e).__name__}; using the irods-ng HTTP API for inheritance")
            http_acl(path, "", perm, recursive)
            return
    s.acls.set(iRODSAccess(perm, path, who, s.zone), recursive=recursive, admin=admin)
    if not recursive or not s.collections.exists(path):
        return
    coll = s.collections.get(path)
    sample = next(iter(coll.data_objects), None) or next(iter(coll.subcollections), None)
    if sample is None or _has_perm(s, sample, who):
        return
    report_once("recursive", "`ichmod -r` over the native protocol only changes the top collection, "
                f"not its contents (e.g. {sample.path}); applying the ACL to each child instead")
    for c, _subs, objs in coll.walk():
        s.acls.set(iRODSAccess(perm, c.path, who, s.zone), admin=admin)
        for o in objs:
            s.acls.set(iRODSAccess(perm, o.path, who, s.zone), admin=admin)


def coll_inheritance(s: iRODSSession, path: str) -> str:
    from irods.models import Collection
    rows = list(s.query(Collection.inheritance).filter(Collection.name == path))
    return (rows[0][Collection.inheritance] or "") if rows else ""


def set_coll_avu(s: iRODSSession, path: str, attr: str, value: str) -> None:
    """imeta set -C (what Ansible's irods_setavu module does)."""
    s.collections.get(path).metadata.set(attr, value)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--env-file", required=True)
    ap.add_argument("--admin-password", required=True)
    ap.add_argument("--test-password", default="test")
    ap.add_argument("--ruleset", required=True, help="yoda-ruleset checkout")
    ap.add_argument("--ansible", required=True, help="UtrechtUniversity/yoda checkout")
    ap.add_argument("--resource", default="irodsResc")
    ap.add_argument("--issues-file", default="", help="write provisioning issues as JSON here")
    ap.add_argument("--ctrl-url", default="http://127.0.0.1:18088", help="irods-ng HTTP API (fallbacks only)")
    args = ap.parse_args()

    global CTRL_URL, ADMIN_PW
    CTRL_URL, ADMIN_PW = args.ctrl_url, args.admin_password
    t0 = time.monotonic()
    s = session(args.env_file, "rods", args.admin_password)
    zone = s.zone
    resc = args.resource
    rs = args.ruleset
    with open(os.path.join(args.ansible, "roles/yoda_test/defaults/main.yml")) as f:
        defaults = yaml.safe_load(f.read().replace("{{ test_password }}", args.test_password))
    test_files = os.path.join(args.ansible, "roles/yoda_test/files")

    from irods.models import User

    # ---- iRODS installation defaults Yoda relies on ----------------------------
    print("irods: server defaults (public group, rule parameters)", flush=True)
    existing_groups = {r[User.name] for r in s.query(User.name).filter(User.type == "rodsgroup")}
    if "public" not in existing_groups:
        # A stock iRODS install creates the `public` group (every user is a member).
        msg = "group `public` does not exist after `rods-ctrl migrate` (stock iRODS creates it); creating it"
        FAILURES.append(msg)
        print(f"    ! {msg}", flush=True)
        soft("mkgroup public", s.groups.create, "public")
        soft("atg public rods", s.groups.addmember, "public", "rods")
    probe_rule_params(s)
    # irods_icat role: the anonymous user (published data, anonymous davrods) with
    # read access on /<zone>/home.
    if not soft("lu anonymous", lambda: [r for r in s.query(User.name).filter(User.name == "anonymous")]):
        soft("mkuser anonymous", s.users.create, "anonymous", "rodsuser")
    soft("ichmod -M read anonymous home", acl, s, "read", "anonymous", f"/{zone}/home", False, True)

    # ---- yoda_rulesets role ---------------------------------------------------
    print("yoda_rulesets: privilege groups (tools/group-manager-setup.sh)", flush=True)
    existing_groups = {r[User.name] for r in s.query(User.name).filter(User.type == "rodsgroup")}
    for g in ("priv-group-add", "priv-category-add", "priv-admin"):
        if g in existing_groups:
            continue
        step(f"mkgroup {g}")
        soft(f"mkgroup {g}", s.groups.create, g)
        soft(f"atg {g} rods", s.groups.addmember, g, "rods")
        home = f"/{zone}/home/{g}"
        if s.collections.exists(home):
            soft(f"ichmod own rods {home}", acl, s, "own", "rods", home, False)
            soft(f"irm -r {home}", s.collections.remove, home, recurse=True, force=True)
        ug = s.groups.get(g)
        for k, v in (("manager", f"rods#{zone}"), ("category", "System"),
                     ("subcategory", "Privileges"), ("description", ".")):
            soft(f"imeta set -u {g} {k}", lambda k=k, v=v: ug.metadata.set(k, v))

    print("yoda_rulesets: system collections (tools/create-system-collections.r)", flush=True)
    out = soft("create-system-collections.r", run_rule_file, s,
               os.path.join(rs, "tools/create-system-collections.r"), {"*enableRevisions": "1"})
    if out:
        print("    " + out.strip().replace("\n", "\n    "))

    print("yoda_rulesets: metadata schemas", flush=True)
    schemas = sorted(d for d in os.listdir(os.path.join(rs, "schemas"))
                     if os.path.isdir(os.path.join(rs, "schemas", d)))
    ensure_coll(s, f"/{zone}/yoda/schemas")
    soft("ichmod inherit schemas", acl, s, "inherit", "", f"/{zone}/yoda/schemas")
    for name in schemas + ["default"]:
        src = os.path.join(rs, "schemas", "default-3" if name == "default" else name)
        dst = f"/{zone}/yoda/schemas/{name}"
        soft(f"schema {name}", put_tree, s, src, dst, resc)
        soft(f"ichmod inherit {dst}", acl, s, "inherit", "", dst)
        soft(f"ichmod read public {dst}", acl, s, "read", "public", dst)
        soft(f"avu {dst}", set_coll_avu, s, dst, "org_schema_user_selectable", "True")
    soft("ichmod read public schemas", acl, s, "read", "public", f"/{zone}/yoda/schemas")
    step(f"{len(schemas)} schemas + default (= default-3)")

    print("yoda_rulesets: terms, templates, licenses, file formats, publication, flags", flush=True)
    for sub in ("terms", "licenses", "file_formats"):
        src = os.path.join(rs, sub)
        if os.path.isdir(src):
            soft(f"iput -r {sub}", put_tree, s, src, f"/{zone}/yoda/{sub}", resc)
            soft(f"ichmod inherit {sub}", acl, s, "inherit", "", f"/{zone}/yoda/{sub}")
            soft(f"ichmod read public {sub}", acl, s, "read", "public", f"/{zone}/yoda/{sub}")
    ensure_coll(s, f"/{zone}/yoda/templates")
    soft("ichmod inherit templates", acl, s, "inherit", "", f"/{zone}/yoda/templates")
    soft("ichmod read public templates", acl, s, "read", "public", f"/{zone}/yoda/templates")
    for t in ("emptylandingpage.html.j2", "landingpage.html.j2"):
        p = os.path.join(rs, "templates", t)
        if os.path.exists(p):
            soft(f"irsync {t}", s.data_objects.put, p, f"/{zone}/yoda/templates/{t}",
                 **{"forceFlag": "", "destRescName": resc})
    soft("ichmod own priv-admin file_formats", acl, s, "own", "priv-admin", f"/{zone}/yoda/file_formats")
    for sub in ("publication", "flags"):
        soft(f"imkdir {sub}", ensure_coll, s, f"/{zone}/yoda/{sub}")
    for k, v in (("org_datacite_prefix", "10.00012"), ("org_yoda_instance", "irods-ng-e2e"),
                 ("org_moai_host", "localhost"), ("org_random_id_length", "6"),
                 ("org_yoda_prefix", "YODA"), ("org_public_vhost", "localhost"),
                 ("org_public_host", "localhost"), ("org_davrods_vhost", "localhost"),
                 ("org_davrods_anonymous_vhost", "localhost")):
        soft(f"avu /yoda {k}", set_coll_avu, s, f"/{zone}/yoda", k, v)

    # ---- yoda_test role --------------------------------------------------------
    print("yoda_test: users", flush=True)
    users = defaults["test_users"]
    for u in users:
        if not soft(f"lu {u['name']}", lambda n=u["name"]: [r for r in s.query(User.name).filter(User.name == n)]):
            soft(f"mkuser {u['name']}", s.users.create, u["name"], u["type"])
        soft(f"moduser {u['name']} type", s.users.modify, u["name"], "type", u["type"])
        soft(f"moduser {u['name']} password", s.users.modify, u["name"], "password", u["password"])
    step(", ".join(u["name"] for u in users))
    # Verify the passwords set with `iadmin moduser <u> password` work for PAM login.
    bad = [u for u in users if not can_login(args.env_file, u["name"], u["password"])]
    if bad:
        msg = ("PAM login fails after `iadmin moduser <user> password <pw>` over the native protocol "
               f"(for {', '.join(u['name'] for u in bad)}); setting the passwords through the irods-ng HTTP API instead")
        FAILURES.append(msg)
        print(f"    ! {msg}", flush=True)
        for u in bad:
            soft(f"PATCH /v1/users/{u['name']}", http_set_password, args.ctrl_url, args.admin_password, u["name"], u["password"])
        still = [u["name"] for u in bad if not can_login(args.env_file, u["name"], u["password"])]
        if still:
            FAILURES.append(f"PAM login still fails for {', '.join(still)}")
    # install-users-development.yml: OIDC and external (EUS) test users exist in iRODS
    # only (no password; they log in through OIDC / the external user service).
    extra = defaults.get("oidc_test_users", []) + defaults.get("eus_test_users", [])
    for u in extra:
        if not soft(f"lu {u['name']}", lambda n=u["name"]: [r for r in s.query(User.name).filter(User.name == n)]):
            soft(f"mkuser {u['name']}", s.users.create, u["name"], u["type"])
        soft(f"moduser {u['name']} type", s.users.modify, u["name"], "type", u["type"])
    if extra:
        step(", ".join(u["name"] for u in extra))
    # Stock iRODS adds every new user to `public` on mkuser.
    pub = {m.name for m in soft("lg public", lambda: s.groups.get("public").members) or []}
    missing = [u["name"] for u in users if u["name"] not in pub]
    if missing:
        msg = f"new users are not members of `public` (stock iRODS adds them on mkuser): {', '.join(missing)}; adding"
        FAILURES.append(msg)
        print(f"    ! {msg}", flush=True)
        for n in missing:
            soft(f"atg public {n}", s.groups.addmember, "public", n)

    print("yoda_test: groups (uuGroupAdd)", flush=True)
    add_group = ("a { uuGroupAdd(*groupName, *category, *subcategory, *schema_id, *retention_period, "
                 "*description, *dataClassification, *co_identifier, *sram_co, *status, *message); "
                 "writeLine('stdout', '*status *message'); }")
    groups = defaults["test_groups"]
    for g in groups:
        out = soft(f"uuGroupAdd {g['groupName']}", run_rule, s, add_group, {
            "*groupName": g["groupName"], "*category": g["category"], "*subcategory": g["subcategory"],
            "*schema_id": g.get("schema_id", ""), "*retention_period": g.get("retention_period", ""),
            "*description": "Auto-generated by Ansible", "*dataClassification": g["dataClassification"],
            "*co_identifier": "", "*sram_co": "False"})
        if out is not None and not out.strip().startswith("0"):
            FAILURES.append(f"uuGroupAdd {g['groupName']}: {out.strip()}")
            print(f"    ! uuGroupAdd {g['groupName']}: {out.strip()}", flush=True)
    step(f"{len(groups)} groups")
    # uuPostSudoGroupAdd enables inheritance on every new group home except deposit-*.
    no_inh = [g["groupName"] for g in groups
              if not g["groupName"].startswith("deposit-")
              and s.collections.exists(f"/{zone}/home/{g['groupName']}")
              and coll_inheritance(s, f"/{zone}/home/{g['groupName']}") != "1"]
    if no_inh:
        report_once("group-inherit", "group home collections created by uuGroupAdd have no ACL inheritance "
                    f"(stock iRODS + Yoda policies enable it), e.g. /{zone}/home/{no_inh[0]}; enabling it")
        for gname in no_inh:
            soft(f"inherit /home/{gname}", acl, s, "inherit", "", f"/{zone}/home/{gname}", True)

    # Yoda's uuPostSudoObjMetaSet gives datamanager-<category> read access to every
    # research-*/vault-* group of that category when the category is set.
    from irods.models import UserMeta
    cats: dict[str, list[str]] = {}
    for row in s.query(User.name, UserMeta.value).filter(UserMeta.name == "category"):
        cats.setdefault(row[UserMeta.value], []).append(row[User.name])
    for cat, members in cats.items():
        dm = f"datamanager-{cat}"
        if dm not in members:
            continue
        for g in members:
            if not g.startswith("research-"):
                continue
            for home in (f"/{zone}/home/{g}", f"/{zone}/home/vault-{g.split('-', 1)[1]}"):
                if not s.collections.exists(home):
                    continue
                if _has_perm(s, s.collections.get(home), dm):
                    continue
                report_once("dm-acl", f"{dm} has no read access to the groups of category {cat} "
                            f"(e.g. {home}); Yoda's sudo policies grant it. Granting it")
                soft(f"ichmod -r read {dm} {home}", acl, s, "read", dm, home, True)

    print("yoda_test: group members (uuGroupUserAdd + uuGroupUserChangeRole)", flush=True)
    add_member = ("a { uuGroupUserAdd(*groupName, *user, *status, *message); "
                  "uuGroupUserChangeRole(*groupName, *user, *role, *status, *message); "
                  "writeLine('stdout', '*status *message'); }")
    members = defaults["test_group_users"]
    for m in members:
        out = soft(f"member {m['groupName']} {m['user']}", run_rule, s, add_member,
                   {"*groupName": m["groupName"], "*user": m["user"], "*role": m["role"]})
        if out is not None and not out.strip().startswith("0") and "already has this role" not in out:
            FAILURES.append(f"member {m['groupName']} {m['user']}: {out.strip()}")
            print(f"    ! member {m['groupName']} {m['user']}: {out.strip()}", flush=True)
    step(f"{len(members)} memberships")

    print("yoda_test: test data", flush=True)
    for sub in ("testdata", "folder space"):
        soft(f"imkdir research-initial/{sub}", ensure_coll, s, f"/{zone}/home/research-initial/{sub}")
    soft("imkdir research-default-1/transformation", ensure_coll, s,
         f"/{zone}/home/research-default-1/transformation")
    for fn in ("creatures.json", "image.txt", "large-file.html", "lorem.txt", "SIPI_Jelly_Beans_4.1.07.tiff"):
        soft(f"iput {fn}", s.data_objects.put, os.path.join(test_files, fn),
             f"/{zone}/home/research-initial/testdata/{fn}", **{"forceFlag": "", "destRescName": resc})
    soft("iput -r intake_testset_initial", put_tree, s, os.path.join(test_files, "intake_testset_initial"),
         f"/{zone}/home/grp-intake-initial/intake_testset_initial", resc)
    soft("iput teclab-0/yoda-metadata.json", s.data_objects.put, os.path.join(test_files, "yoda-metadata.json"),
         f"/{zone}/home/research-teclab-0/yoda-metadata.json", **{"forceFlag": "", "destRescName": resc})

    print("yoda_test: storage statistics (tools/storage-statistics.r)", flush=True)
    soft("storage-statistics.r", run_rule_file, s, os.path.join(rs, "tools/storage-statistics.r"))

    print("yoda_test: remove rods from test groups (uuGroupUserRemove)", flush=True)
    rm_member = "a { uuGroupUserRemove(*groupName, *user, *status, *message); writeLine('stdout', '*status *message'); }"
    for g in groups:
        if g["groupName"] in defaults.get("intake_datamanager_groups", []):
            continue
        soft(f"rfg {g['groupName']} rods", run_rule, s, rm_member, {"*groupName": g["groupName"], "*user": "rods"})

    s.cleanup()
    print(f"Provisioning finished in {time.monotonic() - t0:.1f}s with {len(FAILURES)} problem(s)", flush=True)
    for f in FAILURES:
        print(f"  PROVISION-ISSUE {f}")
    if args.issues_file:
        with open(args.issues_file, "w") as f:
            json.dump(FAILURES, f, indent=1)
    # Provisioning problems are reported, not fatal: the workflow tests decide.
    return 0


if __name__ == "__main__":
    sys.exit(main())
