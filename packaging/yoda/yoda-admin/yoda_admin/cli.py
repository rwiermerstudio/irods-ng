"""yoda-admin command line."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List

import yaml

from . import __version__, check, jobs, paths, portal, render, secrets, zone
from . import config as cfgmod


def installed_components() -> List[str]:
    return [c for c in ("ruleset", "portal") if os.path.exists(paths.p(f"/usr/share/yoda/{c}/VERSION"))]


def release_version() -> str:
    for c in ("ruleset", "portal", "admin"):
        f = paths.p(f"/usr/share/yoda/{c}/VERSION")
        if os.path.exists(f):
            with open(f) as fh:
                return fh.read().strip()
    return "unknown"


def _load(args) -> Dict[str, Any]:
    raw = cfgmod.load(paths.ETC)
    errors = cfgmod.validate(raw, paths.RULESET_ROOT)
    if errors:
        print("Configuration errors:", file=sys.stderr)
        for e in errors:
            print("  - " + e, file=sys.stderr)
        raise SystemExit(2)
    return raw


# Ansible group_vars name -> (section, key). Enough to convert the variables the core reads.
ANSIBLE_MAP = {
    "yoda_environment": (None, "environment"),
    "irods_zone": ("zone", "name"),
    "irods_icat_fqdn": ("zone", "host"),
    "irods_icat_port": ("zone", "port"),
    "irods_default_resc": ("zone", "default_resource"),
    "irods_repl_resc": ("zone", "replication_resources"),
    "resource_research": ("zone", "research_resource"),
    "resource_vault": ("zone", "vault_resource"),
    "irods_authentication_scheme": ("zone", "auth_scheme"),
    "irods_ssl_verify_server": ("zone", "ssl_verify_server"),
    "yoda_portal_fqdn": ("urls", "portal"),
    "yoda_davrods_fqdn": ("urls", "davrods"),
    "yoda_davrods_anonymous_fqdn": ("urls", "davrods_anonymous"),
    "yoda_public_fqdn": ("urls", "public"),
    "yoda_eus_fqdn": ("urls", "eus"),
    "yoda_instance": ("instance", "name"),
    "yoda_prefix": ("instance", "prefix"),
    "datacite_prefix": ("instance", "datacite_prefix"),
    "yoda_random_id_length": ("instance", "random_id_length"),
    "enable_research": ("features", "research"),
    "enable_deposit": ("features", "deposit"),
    "enable_datarequest": ("features", "datarequest"),
    "enable_open_search": ("features", "open_search"),
    "enable_tokens": ("features", "tokens"),
    "enable_sram": ("features", "sram"),
    "enable_revisions": ("features", "revisions"),
    "enable_async_checksum": ("features", "async_checksum"),
    "send_notifications": ("features", "notifications"),
    "enable_portal_caching": ("features", "portal_caching"),
    "portal_title_text": ("portal", "title"),
    "yoda_theme": ("portal", "theme"),
    "yoda_theme_mapping": ("portal", "theme_mapping"),
    "yoda_portal_wsgi_daemon_threads": ("portal", "threads"),
    "portal_session_cookie_samesite": ("portal", "session_cookie_samesite"),
    "token_lifetime": ("portal", "token_lifetime"),
    "datarequest_help_contact_name": ("portal", "datarequest_help_contact_name"),
    "datarequest_help_contact_email": ("portal", "datarequest_help_contact_email"),
    "yoda_portal_upload_part_files": ("portal", "upload_part_files"),
    "default_yoda_schema": ("content", "default_schema"),
    "text_file_extensions": (None, "text_file_extensions"),
    # rules_uu.cfg pass-through
    "notifications_sender_email": ("ruleset", "notifications_sender_email"),
    "notifications_sender_name": ("ruleset", "notifications_sender_name"),
    "notifications_reply_to": ("ruleset", "notifications_reply_to"),
    "smtp_server": ("ruleset", "smtp_server"),
    "smtp_username": ("ruleset", "smtp_username"),
    "datacite_username": ("ruleset", "datacite_username"),
    "datacite_publisher": ("ruleset", "datacite_publisher"),
    "revision_strategy": ("jobs", "revision_strategy"),
    "async_replication_batch_size": ("jobs", "replication_batch_size"),
    "async_revision_batch_size": ("jobs", "revision_batch_size"),
    "enable_revision_cleanup": ("jobs", "revision_cleanup"),
    "enable_data_package_archive": ("jobs", "data_package_archive"),
    "enable_inactivity_notification": ("jobs", "inactivity_notification"),
    "async_checksum_delay_time": ("ruleset", "async_checksum_delay_time"),
    "async_replication_delay_time": ("ruleset", "async_replication_delay_time"),
    "async_revision_delay_time": ("ruleset", "async_revision_delay_time"),
}
ANSIBLE_SECRETS = {"smtp_password", "datacite_password", "eus_api_secret", "sram_api_key",
                   "token_database_password", "oidc_client_secret"}


def import_ansible(path: str) -> int:
    with open(path) as fh:
        src = yaml.safe_load(fh) or {}
    out: Dict[str, Any] = {"version": cfgmod.CONFIG_VERSION}
    unmapped, secret_names = [], []
    for k, v in src.items():
        if isinstance(v, str) and "{{" in v:
            unmapped.append(f"{k} (Jinja expression)")
            continue
        if k in ANSIBLE_SECRETS:
            secret_names.append(k)
            continue
        if k in ANSIBLE_MAP:
            sec, key = ANSIBLE_MAP[k]
            if k == "irods_repl_resc" and isinstance(v, str):
                v = [v]
            if k.startswith("enable_") or k == "send_notifications":
                v = bool(int(v)) if not isinstance(v, bool) else v
            if sec is None:
                out[key] = v
            else:
                out.setdefault(sec, {})[key] = v
        else:
            unmapped.append(k)
    print(yaml.safe_dump(out, sort_keys=False), end="")
    print(f"# {len(unmapped)} variable(s) not converted (reference components or derived): "
          + ", ".join(sorted(unmapped)))
    if secret_names:
        print("# secrets found; write each to /etc/yoda/secrets/<name> (0600): " + ", ".join(sorted(secret_names)))
    return 0


def main(argv: List[str] = None) -> int:
    ap = argparse.ArgumentParser(prog="yoda-admin", description="Configure, bootstrap, upgrade and check Yoda.")
    ap.add_argument("--version", action="version", version=f"yoda-admin {__version__} (release {release_version()})")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("config", help="validate, render or show the configuration")
    cs = c.add_subparsers(dest="action", required=True)
    cs.add_parser("validate")
    r = cs.add_parser("render")
    r.add_argument("--component", action="append", choices=["ruleset", "portal"],
                   help="default: the installed components")
    cs.add_parser("show", help="effective configuration with defaults (no secrets)")
    ia = cs.add_parser("import-ansible", help="convert an Ansible group_vars file to yoda.yml")
    ia.add_argument("file")

    s = sub.add_parser("secrets", help="manage secret files")
    ss = s.add_subparsers(dest="action", required=True)
    si = ss.add_parser("init", help="create random values for generated secrets")
    si.add_argument("--dir")
    ss.add_parser("list")

    z = sub.add_parser("zone", help="bootstrap and migrate the iRODS zone (run as the iRODS service account)")
    zs = z.add_subparsers(dest="action", required=True)
    zs.add_parser("status")
    zu = zs.add_parser("upgrade", help="apply pending migrations and sync content (idempotent)")
    zu.add_argument("--dry-run", action="store_true")
    zu.add_argument("--wait", type=int, default=0, metavar="SECS", help="wait for iRODS first")
    zu.add_argument("-v", "--verbose", action="store_true")

    j = sub.add_parser("jobs", help="scheduled jobs of the ruleset")
    js = j.add_subparsers(dest="action", required=True)
    js.add_parser("list")
    jr = js.add_parser("run")
    jr.add_argument("name")
    js.add_parser("scheduler", help="run due jobs every minute (containers)")
    jsd = js.add_parser("systemd", help="print or write systemd timer units (packages)")
    jsd.add_argument("--write", metavar="DIR")

    po = sub.add_parser("portal", help="run the portal (systemd unit and container entrypoint)")
    pos = po.add_subparsers(dest="action", required=True)
    pos.add_parser("run")
    pos.add_parser("command", help="print the command `run` would execute")

    ch = sub.add_parser("check", help="conformance and health report")
    ch.add_argument("--zone", action="store_true", help="also query the zone version")
    ch.add_argument("--http", action="store_true", help="also probe the public portal URL")
    ch.add_argument("--json", action="store_true")

    a = ap.parse_args(argv)

    if a.cmd == "config":
        if a.action == "import-ansible":
            return import_ansible(a.file)
        raw = _load(a)
        if a.action == "validate":
            print(f"configuration valid ({len(cfgmod.config_files(paths.ETC))} file(s))")
            return 0
        if a.action == "show":
            print(yaml.safe_dump(cfgmod.with_defaults(raw), sort_keys=False), end="")
            return 0
        comps = a.component or installed_components()
        changed = render.render_all(raw, comps, release_version())
        print(f"rendered {', '.join(comps) or 'nothing'}; changed: {', '.join(changed) or 'none'}")
        return 0

    if a.cmd == "secrets":
        if a.action == "init":
            made = secrets.init(a.dir)
            print("created: " + (", ".join(made) or "nothing (all present)"))
        else:
            for name, (desc, _g) in secrets.KNOWN.items():
                where = secrets.path_of(name)
                print(f"{name:26} {'set' if where else '-':4} {desc}")
        return 0

    if a.cmd == "zone":
        full = cfgmod.with_defaults(_load(a))
        try:
            if a.action == "status":
                print(json.dumps(zone.status(full), indent=2))
                return 0
            if a.wait:
                zone.wait_for_irods(a.wait)
            ctx = zone.upgrade(full, dry_run=a.dry_run, verbose=a.verbose)
            print(f"zone upgrade done; changes: {len(ctx.changed)}")
            for ch_ in ctx.changed:
                print("  - " + ch_)
            return 0
        except zone.ZoneError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1

    if a.cmd == "jobs":
        full = cfgmod.with_defaults(_load(a))
        cat = jobs.catalogue(full)
        if a.action == "list":
            for jb in cat:
                print(f"{jb['name']:30} {jb['cron']:14} {'on' if jb['enabled'] else 'off'}")
            return 0
        if a.action == "run":
            match = [jb for jb in cat if jb["name"] == a.name]
            if not match:
                print(f"unknown job {a.name}", file=sys.stderr)
                return 2
            return jobs.run(match[0])
        if a.action == "scheduler":
            jobs.scheduler(cat)
            return 0
        units = jobs.systemd_units(cat, full["zone"]["service_account"])
        if a.write:
            os.makedirs(a.write, exist_ok=True)
            for name, body in units.items():
                with open(os.path.join(a.write, name), "w") as fh:
                    fh.write(body)
            print(f"wrote {len(units)} units to {a.write}")
        else:
            for name, body in units.items():
                print(f"# {name}\n{body}")
        return 0

    if a.cmd == "portal":
        raw = _load(a)
        full = cfgmod.with_defaults(raw)
        if a.action == "command":
            print(" ".join(portal.command(full)))
            return 0
        # As root (container entrypoint) render first; as the service user use what postinst rendered.
        if os.access(os.path.join(paths.GENERATED, "portal"), os.W_OK):
            render.render_all(raw, ["portal"], release_version())
        portal.run(full)
        return 0

    if a.cmd == "check":
        raw = cfgmod.load(paths.ETC)
        return check.report(check.checks(raw, a.zone, a.http), a.json)
    return 2
