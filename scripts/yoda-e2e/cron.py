#!/usr/bin/env python3
"""Run Yoda's cron jobs the way Yoda's Ansible installs them (`irule -F tools/<job>.r` as rods).

Usage: cron.py --env-file ENV --password PW --ruleset DIR [--interval S] job.r [job.r ...]
With --interval 0 the jobs run once.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import time

from irods.rule import Rule
from irods.session import iRODSSession

IRL = "irods_rule_engine_plugin-irods_rule_language-instance"


def run(env_file: str, password: str, path: str) -> str:
    with open(env_file) as f:
        env = json.load(f)
    with open(path) as f:
        body = "\n".join(ln for ln in f.read().splitlines()
                         if not ln.startswith("#!") and not re.match(r"^\s*(INPUT|OUTPUT)\s", ln))
    ctx = ssl.create_default_context(cafile=env["irods_ssl_ca_certificate_file"])
    with iRODSSession(host=env["irods_host"], port=env["irods_port"], user=env["irods_user_name"],
                      zone=env["irods_zone_name"], password=password, authentication_scheme="pam_password",
                      ssl_context=ctx, **{k: v for k, v in env.items() if k.startswith("irods_") and k not in (
                          "irods_host", "irods_port", "irods_user_name", "irods_zone_name",
                          "irods_authentication_scheme")}) as s:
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
    ap.add_argument("jobs", nargs="+")
    args = ap.parse_args()
    while True:
        for job in args.jobs:
            try:
                out = run(args.env_file, args.password, os.path.join(args.ruleset, "tools", job))
                print(f"[cron] {job}: ok {out.strip()[:200]}", flush=True)
            except Exception as e:  # noqa: BLE001
                print(f"[cron] {job}: {type(e).__name__}: {e}", flush=True)
        if args.interval <= 0:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
