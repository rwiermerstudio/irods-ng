"""The scheduled jobs of the Yoda ruleset, defined once for both flavors.

Ansible installs these as 20 crontab entries of the iRODS service account. Here they
are one catalogue that yields:
  * systemd timers (packages):        yoda-admin jobs systemd --write
  * an in-process scheduler (images): yoda-admin jobs scheduler   (the yoda-jobs container)
  * a manual run:                     yoda-admin jobs run <name>
Schedules and commands are those of roles/yoda_rulesets/tasks/yoda-ruleset.yml (v2.1.4).
"""
from __future__ import annotations

import datetime as dt
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from . import paths

IRL = "irods_rule_engine_plugin-irods_rule_language-instance"


def _rule(script: str) -> List[str]:
    return ["irule", "-r", IRL, "-F", os.path.join(paths.RULESET_ROOT, "tools", script)]


def _tool(*args: str) -> List[str]:
    return [os.path.join(paths.RULESET_ROOT, "tools", args[0]), *args[1:]]


def catalogue(full: Dict[str, Any]) -> List[Dict[str, Any]]:
    f = full["features"]
    jb = full["jobs"]
    py = sys.executable if os.path.basename(sys.executable).startswith("python3") else "python3"
    jobs = [
        # name, cron "min hour dom mon dow", command, enabled
        ("process-publication", "* * * * *", _rule("process-publication.r"), True),
        ("copy-to-vault", "* * * * *", _rule("copy-to-vault.r"), True),
        ("lift-embargos", "1 0 * * *", _rule("lift-embargos.r"), True),
        ("storage-statistics", "0 5 * * *", _rule("storage-statistics.r"), True),
        ("revision-cleanup", "0 2 * * *",
         [py, os.path.join(paths.RULESET_ROOT, "tools", "revision-clean-up.py"), "{now_utc}",
          jb["revision_strategy"]], f["revisions"] and jb["revision_cleanup"]),
        ("async-replication", "*/5 * * * *",
         [py, os.path.join(paths.RULESET_ROOT, "tools", "async-data-replicate.py"),
          "--balance_id_min=1", "--balance_id_max=64", f"--batch_size_limit={jb['replication_batch_size']}"], True),
        ("async-revisions", "*/4 * * * *",
         [py, os.path.join(paths.RULESET_ROOT, "tools", "async-data-revision.py"),
          "--balance_id_min=1", "--balance_id_max=64", f"--batch_size_limit={jb['revision_batch_size']}"], f["revisions"]),
        ("vault-archive", "*/6 * * * *", _rule("vault-archive.r"),
         jb["data_package_archive"]),
        ("mail-daily-report", "30 6 * * *", ["bash", *_tool("mail/mail-daily-report.sh")], f["notifications"]),
        ("mail-weekly-report", "30 23 * * 0", ["bash", *_tool("mail/mail-weekly-report.sh")], f["notifications"]),
        ("notify-retention", "30 3 * * *",
         ["bash", *_tool("notification/notification-datamanager-retention.sh")], f["notifications"]),
        ("notify-group-expiration", "55 3 * * *",
         ["bash", *_tool("notification/notification-groups-expiration-date.sh")], f["notifications"]),
        ("notify-token-expiry", "45 4 * * *",
         ["bash", *_tool("notification/notification-data-access-token-expiry.sh")], f["tokens"]),
        ("notify-group-inactivity", "10 5 * * *",
         ["bash", *_tool("notification/notification-groups-inactivity.sh")],
         jb["inactivity_notification"]),
        ("datarequest-review-expiration", "* * * * *",
         _rule("datarequest-check-review-period-expiration.r"), f["datarequest"]),
        ("sram-external-users-sync", "12 * * * *", _rule("sram/sram-external-users-sram-sync.r"), f["sram"]),
        ("sram-sync", "42 * * * *", _rule("sram/sram-sync.r"), f["sram"]),
        ("deaccession-deletion", "30 23 * * *", _rule("pending-deaccession-deletion.r"), True),
    ]
    return [{"name": n, "cron": c, "command": cmd, "enabled": e} for n, c, cmd, e in jobs]


# ---------------------------------------------------------------- cron matching

def _field_matches(spec: str, value: int, lo: int, hi: int) -> bool:
    for part in spec.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/")
            step = int(s)
        if part == "*":
            a, b = lo, hi
        elif "-" in part:
            a, b = (int(x) for x in part.split("-"))
        else:
            a = b = int(part)
        if a <= value <= b and (value - a) % step == 0:
            return True
    return False


def due(cron: str, t: dt.datetime) -> bool:
    m, h, dom, mon, dow = cron.split()
    return (_field_matches(m, t.minute, 0, 59) and _field_matches(h, t.hour, 0, 23)
            and _field_matches(dom, t.day, 1, 31) and _field_matches(mon, t.month, 1, 12)
            and _field_matches(dow, (t.isoweekday() % 7), 0, 6))


def to_oncalendar(cron: str) -> str:
    """5-field cron -> systemd OnCalendar (enough for the schedules above)."""
    m, h, dom, mon, dow = cron.split()

    def conv(f: str) -> str:
        if f == "*":
            return "*"
        if f.startswith("*/"):
            return "0/" + f[2:]
        if "-" in f and "/" in f:
            rng, step = f.split("/")
            return rng.split("-")[0] + "/" + step
        return f.zfill(2) if f.isdigit() else f
    days = {"0": "Sun", "1": "Mon", "2": "Tue", "3": "Wed", "4": "Thu", "5": "Fri", "6": "Sat", "7": "Sun"}
    prefix = (days[dow] + " ") if dow != "*" else ""
    return f"{prefix}*-{conv(mon)}-{conv(dom)} {conv(h)}:{conv(m)}:00"


def expand(cmd: List[str]) -> List[str]:
    now = str(int(time.time()))
    return [a.replace("{now_utc}", now) for a in cmd]


def run(job: Dict[str, Any], log_dir: Optional[str] = None) -> int:
    log_dir = log_dir or os.environ.get("YODA_JOB_LOG_DIR", "/var/log/yoda/jobs")
    os.makedirs(log_dir, exist_ok=True)
    with open(os.path.join(log_dir, job["name"] + ".log"), "a") as log:
        log.write(f"--- {dt.datetime.now().isoformat(timespec='seconds')} start\n")
        log.flush()
        p = subprocess.run(expand(job["command"]), stdout=log, stderr=subprocess.STDOUT)
        log.write(f"--- exit {p.returncode}\n")
    return p.returncode


def scheduler(jobs: List[Dict[str, Any]]) -> None:
    """Minute scheduler for containers. A job that is still running is not started again."""
    running: Dict[str, subprocess.Popen] = {}
    enabled = [j for j in jobs if j["enabled"]]
    print(f"yoda-jobs: {len(enabled)} jobs enabled: {', '.join(j['name'] for j in enabled)}", flush=True)
    while True:
        now = dt.datetime.now().replace(second=0, microsecond=0)
        for j in enabled:
            p = running.get(j["name"])
            if p is not None and p.poll() is None:
                continue
            if due(j["cron"], now):
                running[j["name"]] = subprocess.Popen(
                    [sys.executable, "-m", "yoda_admin", "jobs", "run", j["name"]])
        time.sleep(60 - dt.datetime.now().second + 0.5)


def systemd_units(jobs: List[Dict[str, Any]], user: str) -> Dict[str, str]:
    units: Dict[str, str] = {}
    for j in jobs:
        if not j["enabled"]:
            continue
        n = f"yoda-job-{j['name']}"
        units[n + ".service"] = (
            "[Unit]\n"
            f"Description=Yoda job {j['name']}\n"
            "After=irods.service\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"User={user}\n"
            f"ExecStart=/usr/bin/yoda-admin jobs run {j['name']}\n")
        units[n + ".timer"] = (
            "[Unit]\n"
            f"Description=Schedule for Yoda job {j['name']}\n\n"
            "[Timer]\n"
            f"OnCalendar={to_oncalendar(j['cron'])}\n"
            "Persistent=false\n\n"
            "[Install]\n"
            "WantedBy=timers.target\n")
    return units
