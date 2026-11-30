#!/usr/bin/env python3
"""Run Yoda's cron jobs the way Yoda's Ansible installs them (`irule -F tools/<job>.r` as rods).

Usage: cron.py --env-file ENV --password PW --ruleset DIR [--interval S] [--settle S] job.r [job.r ...]
With --interval 0 the jobs run once.

copy-to-vault.r only runs once every folder waiting for it has waited --settle seconds. Yoda's
API suite accepts a folder and then polls every 2 s for ACCEPTED; a copy that starts and ends
between the accept and the first poll moves the folder past ACCEPTED (to SECURED, then FOLDER),
so the poll never matches. Yoda's own cron runs once a minute, which makes that rare; this harness
runs every 20 s and secures small folders in well under a second.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import time

from irods.models import Collection, CollectionMeta
from irods.rule import Rule
from irods.session import iRODSSession

IRL = "irods_rule_engine_plugin-irods_rule_language-instance"
# Job -> the collection AVU Yoda sets to CRONJOB_PENDING for it (constants.UUORGMETADATAPREFIX +
# "cronjob_copy_to_vault", constants.CRONJOB_STATE["PENDING"]).
PENDING_AVU = {"copy-to-vault.r": "org_cronjob_copy_to_vault"}


def session(env_file: str, password: str) -> iRODSSession:
    with open(env_file) as f:
        env = json.load(f)
    ctx = ssl.create_default_context(cafile=env["irods_ssl_ca_certificate_file"])
    return iRODSSession(host=env["irods_host"], port=env["irods_port"], user=env["irods_user_name"],
                        zone=env["irods_zone_name"], password=password, authentication_scheme="pam_password",
                        ssl_context=ctx, **{k: v for k, v in env.items() if k.startswith("irods_") and k not in (
                            "irods_host", "irods_port", "irods_user_name", "irods_zone_name",
                            "irods_authentication_scheme")})


def pending(env_file: str, password: str, attr: str) -> set[str]:
    """Collections whose `attr` AVU is CRONJOB_PENDING."""
    with session(env_file, password) as s:
        q = s.query(Collection.name).filter(CollectionMeta.name == attr, CollectionMeta.value == "CRONJOB_PENDING")
        return {row[Collection.name] for row in q}


def settle(env_file: str, password: str, attr: str, wait: float, first_seen: dict[str, float]) -> None:
    """Return once every collection pending on `attr` has been seen pending for `wait` seconds."""
    while True:
        try:
            now = time.monotonic()
            paths = pending(env_file, password, attr)
        except Exception as e:  # noqa: BLE001 - run the job anyway, as Yoda's cron would
            print(f"[cron] pending query on {attr}: {type(e).__name__}: {e}", flush=True)
            return
        for gone in set(first_seen) - paths:
            del first_seen[gone]
        for p in paths:
            first_seen.setdefault(p, now)
        young = [now - first_seen[p] for p in paths if now - first_seen[p] < wait]
        if not young:
            return
        time.sleep(wait - max(young))


def run(env_file: str, password: str, path: str) -> str:
    with open(path) as f:
        body = "\n".join(ln for ln in f.read().splitlines()
                         if not ln.startswith("#!") and not re.match(r"^\s*(INPUT|OUTPUT)\s", ln))
    with session(env_file, password) as s:
        out = Rule(s, instance_name=IRL, body=body, params={"*dummy": '""'}, output="ruleExecOut").execute()
        try:
            buf = out.MsParam_PI[0].inOutStruct.stdoutBuf.buf
            return buf.rstrip(b"\0").decode(errors="replace") if isinstance(buf, bytes) else str(buf or "")
        except Exception:  # noqa: BLE001
            return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--env-file", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--ruleset", required=True)
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--settle", type=float, default=6,
                    help="seconds a folder stays pending before copy-to-vault.r may take it (0: no wait)")
    ap.add_argument("jobs", nargs="+")
    args = ap.parse_args()
    first_seen: dict[str, dict[str, float]] = {}
    while True:
        for job in args.jobs:
            try:
                if args.settle > 0 and job in PENDING_AVU:
                    settle(args.env_file, args.password, PENDING_AVU[job], args.settle,
                           first_seen.setdefault(job, {}))
                out = run(args.env_file, args.password, os.path.join(args.ruleset, "tools", job))
                print(f"[cron] {job}: ok {out.strip()[:200]}", flush=True)
            except Exception as e:  # noqa: BLE001
                print(f"[cron] {job}: {type(e).__name__}: {e}", flush=True)
        if args.interval <= 0:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
