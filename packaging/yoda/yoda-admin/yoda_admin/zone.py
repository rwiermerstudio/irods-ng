"""Bring an iRODS zone to the state a Yoda release expects.

Replaces the 67 imperative tasks of the Ansible role `yoda_rulesets` with:

  * migrations: numbered, run once, recorded as the AVU org_yoda_zone_version on /<zone>
  * sync:       declarative steps that run on every `zone upgrade` (content, config AVUs)

Both use the same tools the Ansible role uses (iCommands as the iRODS service
account and the scripts shipped in the ruleset), so the result is identical.
Every step is idempotent: running `zone upgrade` twice changes nothing the second time.
"""
from __future__ import annotations

import os
import socket
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import config as cfgmod
from . import paths

IRL = "irods_rule_engine_plugin-irods_rule_language-instance"
VERSION_ATTR = "org_yoda_zone_version"
LOCK_ATTR = "org_yoda_zone_lock"
LOCK_STALE_SECS = 1800


class ZoneError(Exception):
    pass


class Ctx:
    def __init__(self, full: Dict[str, Any], dry_run: bool = False, verbose: bool = False):
        self.full = full
        self.zone = full["zone"]["name"]
        self.resc = full["zone"]["default_resource"]
        self.dry_run = dry_run
        self.verbose = verbose
        self.ruleset = paths.RULESET_ROOT
        self.changed: List[str] = []

    @property
    def yoda(self) -> str:
        return f"/{self.zone}/yoda"

    def run(self, args: List[str], check: bool = True, write: bool = True) -> Tuple[int, str, str]:
        if self.dry_run and write:
            print("    would run:", " ".join(args))
            return 0, "", ""
        if self.verbose:
            print("    $", " ".join(args))
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if check and p.returncode != 0:
            raise ZoneError(f"{' '.join(args)} failed ({p.returncode}): {p.stderr.strip() or p.stdout.strip()}")
        return p.returncode, p.stdout, p.stderr

    def exists(self, coll: str) -> bool:
        rc, _o, err = self.run(["ils", coll], check=False, write=False)
        return rc == 0

    def mkcoll(self, coll: str, inherit: bool = True, public_read: bool = True) -> None:
        if self.exists(coll):
            return
        self.run(["imkdir", "-p", coll])
        if inherit:
            self.run(["ichmod", "-rM", "inherit", coll])
        if public_read:
            self.run(["ichmod", "-rM", "read", "public", coll])
        self.changed.append(f"created {coll}")

    def avu_get(self, coll: str, attr: str) -> Optional[str]:
        rc, out, _ = self.run(["imeta", "ls", "-C", coll, attr], check=False, write=False)
        if rc != 0:
            return None
        for line in out.splitlines():
            if line.startswith("value: "):
                return line[len("value: "):]
        return None

    def avu_set(self, coll: str, attr: str, value: str) -> None:
        if self.avu_get(coll, attr) == value:
            return
        self.run(["imeta", "set", "-C", coll, attr, value])
        self.changed.append(f"AVU {attr}={value} on {coll}")


# ---------------------------------------------------------------- migrations (run once)

def m0001_privilege_groups(c: Ctx) -> None:
    """Group-manager privilege groups (tools/group-manager-setup.sh)."""
    _rc, out, _ = c.run(["iadmin", "lg"], write=False)
    if "priv-admin" not in out.split():
        c.run([os.path.join(c.ruleset, "tools", "group-manager-setup.sh")])
        c.changed.append("privilege groups")


def m0002_system_collections(c: Ctx) -> None:
    """System collections /<zone>/yoda and, with revisions, /<zone>/yoda/revisions."""
    rev = 1 if c.full["features"]["revisions"] else 0
    c.run(["irule", "-r", IRL, "-F", os.path.join(c.ruleset, "tools", "create-system-collections.r"),
           f"*enableRevisions={rev}"])


def m0003_yoda_collections(c: Ctx) -> None:
    """Collections the portal and ruleset read: schemas, templates, licenses, publication, flags."""
    for name in ("schemas", "templates", "licenses"):
        c.mkcoll(f"{c.yoda}/{name}")
    for name in ("publication", "flags"):
        c.mkcoll(f"{c.yoda}/{name}", inherit=False, public_read=False)


MIGRATIONS: List[Tuple[int, str, Callable[[Ctx], None]]] = [
    (1, "privilege groups", m0001_privilege_groups),
    (2, "system collections", m0002_system_collections),
    (3, "yoda collections", m0003_yoda_collections),
]
LATEST = MIGRATIONS[-1][0]


# ---------------------------------------------------------------- sync (every run)

def shipped_schemas(c: Ctx) -> List[str]:
    d = os.path.join(c.ruleset, "schemas")
    return sorted(n for n in os.listdir(d) if os.path.isdir(os.path.join(d, n))) if os.path.isdir(d) else []


def s_schemas(c: Ctx) -> None:
    wanted = c.full["content"]["schemas"] or {n: {"active": True} for n in shipped_schemas(c)}
    tool = os.path.join(c.ruleset, "tools", "update-schema.py")
    for name, opts in sorted(wanted.items()):
        src = os.path.join(c.ruleset, "schemas", name)
        if not os.path.isdir(src):
            raise ZoneError(f"content.schemas.{name}: not shipped by the installed ruleset")
        dst = f"{c.yoda}/schemas/{name}"
        c.mkcoll(dst)
        _rc, out, _ = c.run(["python3", tool, "--default-resource", c.resc, src, dst])
        if "Changed" in out:
            c.changed.append(f"schema {name}")
        c.avu_set(dst, "org_schema_user_selectable", "True" if (opts or {}).get("active", True) else "False")
    default = c.full["content"]["default_schema"]
    c.mkcoll(f"{c.yoda}/schemas/default")
    _rc, out, _ = c.run(["python3", tool, "--default-resource", c.resc,
                         os.path.join(c.ruleset, "schemas", default), f"{c.yoda}/schemas/default"])
    if "Changed" in out:
        c.changed.append("default schema")
    c.avu_set(f"{c.yoda}/schemas/default", "org_schema_user_selectable", "True")


def s_put_once(c: Ctx, name: str, owner_group: Optional[str] = None) -> None:
    """terms and file_formats: installed when absent, then owned by the functional admins."""
    dst = f"{c.yoda}/{name}"
    if not c.exists(dst):
        c.run(["iput", "-R", c.resc, "-r", os.path.join(c.ruleset, name), c.yoda])
        c.run(["ichmod", "-rM", "inherit", dst])
        c.run(["ichmod", "-rM", "read", "public", dst])
        c.changed.append(f"installed {name}")
    if owner_group:
        _rc, out, _ = c.run(["ils", "-A", dst], write=False)
        if f"g:{owner_group}#{c.zone}:own" not in out:
            c.run(["ichmod", "-rM", "own", owner_group, dst])


def s_rsync(c: Ctx, name: str) -> None:
    rc, out, _ = c.run(["irsync", "-Kr", "-R", c.resc, os.path.join(c.ruleset, name) + "/",
                        f"i:{c.yoda}/{name}/"], check=False)
    if rc not in (0, 1):
        raise ZoneError(f"irsync of {name} failed")


def s_config_avus(c: Ctx) -> None:
    """Instance settings the ruleset reads from AVUs on /<zone>/yoda."""
    u, i = c.full["urls"], c.full["instance"]
    avus = {
        "org_yoda_instance": i["name"],
        "org_yoda_prefix": i["prefix"],
        "org_random_id_length": str(i["random_id_length"]),
        "org_public_vhost": u["public"],
        "org_public_host": u["public"],
        "org_moai_host": u["public"],
        "org_davrods_vhost": u["davrods"],
    }
    if i["datacite_prefix"]:
        avus["org_datacite_prefix"] = i["datacite_prefix"]
    if u.get("davrods_anonymous"):
        avus["org_davrods_anonymous_vhost"] = u["davrods_anonymous"]
    for k, v in avus.items():
        c.avu_set(c.yoda, k, v)


def s_datarequest(c: Ctx) -> None:
    if not c.full["features"]["datarequest"]:
        return
    if not c.exists(f"{c.yoda}/datarequest"):
        c.run(["imkdir", f"{c.yoda}/datarequest"])
        c.run(["ichmod", "read", "public", f"{c.yoda}/datarequest"])
    if not c.exists(f"{c.yoda}/datarequest/schemas"):
        c.run([os.path.join(c.ruleset, "tools", "install-datarequest-schemas.sh"), c.zone])
    if not c.exists(f"/{c.zone}/home/datarequests-research"):
        c.run([os.path.join(c.ruleset, "tools", "create-data-directory.sh")])


SYNC: List[Tuple[str, Callable[[Ctx], None]]] = [
    ("metadata schemas", s_schemas),
    ("terms", lambda c: s_put_once(c, "terms")),
    ("templates", lambda c: s_rsync(c, "templates")),
    ("licenses", lambda c: s_rsync(c, "licenses")),
    ("file formats", lambda c: s_put_once(c, "file_formats", owner_group="priv-admin")),
    ("instance AVUs", s_config_avus),
    ("datarequest module", s_datarequest),
]


# ---------------------------------------------------------------- driver

def current_version(c: Ctx) -> int:
    v = c.avu_get(f"/{c.zone}", VERSION_ATTR)
    return int(v) if v and v.isdigit() else 0


def _lock(c: Ctx) -> str:
    me = f"{socket.gethostname()}:{os.getpid()}:{int(time.time())}"
    held = c.avu_get(f"/{c.zone}", LOCK_ATTR)
    if held:
        try:
            age = time.time() - int(held.rsplit(":", 1)[1])
        except (ValueError, IndexError):
            age = LOCK_STALE_SECS + 1
        if age < LOCK_STALE_SECS:
            raise ZoneError(f"zone upgrade already running ({held}); retry later or remove the AVU {LOCK_ATTR}")
    c.run(["imeta", "set", "-C", f"/{c.zone}", LOCK_ATTR, me])
    if c.avu_get(f"/{c.zone}", LOCK_ATTR) != me and not c.dry_run:
        raise ZoneError("lost the race for the zone upgrade lock")
    return me


def _unlock(c: Ctx) -> None:
    c.run(["imeta", "rm", "-C", f"/{c.zone}", LOCK_ATTR, c.avu_get(f"/{c.zone}", LOCK_ATTR) or ""], check=False)


def status(full: Dict[str, Any]) -> Dict[str, Any]:
    c = Ctx(full)
    v = current_version(c)
    return {"zone": c.zone, "version": v, "latest": LATEST,
            "pending": [f"{n:04d} {t}" for n, t, _ in MIGRATIONS if n > v]}


def upgrade(full: Dict[str, Any], dry_run: bool = False, verbose: bool = False) -> Ctx:
    c = Ctx(full, dry_run=dry_run, verbose=verbose)
    _lock(c)
    try:
        v = current_version(c)
        for n, title, fn in MIGRATIONS:
            if n <= v:
                continue
            print(f"  migration {n:04d}: {title}")
            fn(c)
            if not dry_run:
                c.run(["imeta", "set", "-C", f"/{c.zone}", VERSION_ATTR, str(n)])
        for title, fn in SYNC:
            print(f"  sync: {title}")
            fn(c)
    finally:
        if not dry_run:
            _unlock(c)
    return c


def wait_for_irods(timeout: int = 300) -> None:
    deadline = time.time() + timeout
    while True:
        p = subprocess.run(["ils", "/"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if p.returncode == 0:
            return
        if time.time() > deadline:
            raise ZoneError("iRODS did not answer `ils /` in time; is the service account authenticated (iinit)?")
        time.sleep(2)


def load_full() -> Dict[str, Any]:
    return cfgmod.with_defaults(cfgmod.load(paths.ETC))
