"""`yoda-admin portal run`: start the portal the same way in a container and under systemd.

The portal runs as one mod_wsgi daemon process with N threads, exactly as the Apache vhost
of the Ansible role runs it, but through mod_wsgi-express so it does not need (or touch)
the system Apache configuration. TLS, HSTS and bot protection are the edge proxy's job.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List

from . import paths

VENV = paths.p("/usr/lib/yoda/portal/venv")


def command(full: Dict[str, Any]) -> List[str]:
    po = full["portal"]
    host, port = po["listen"].rsplit(":", 1)
    root = paths.PORTAL_ROOT
    run_dir = os.environ.get("YODA_PORTAL_RUN_DIR", "/run/yoda-portal")
    wsgi = "yoda_debug.wsgi" if full["environment"] == "development" else "yoda.wsgi"
    cmd = [os.path.join(VENV, "bin", "mod_wsgi-express"), "start-server", os.path.join(root, wsgi),
           "--host", host, "--port", port,
           "--processes", "1", "--threads", str(po["threads"]),
           "--server-root", run_dir,
           "--python-path", root,
           "--application-type", "script",
           "--url-alias", "/static", os.path.join(root, "static"),
           "--include-file", paths.p("/usr/share/yoda/portal-httpd/static-aliases.conf"),
           "--trust-proxy-header", "X-Forwarded-Proto",
           "--trust-proxy-header", "X-Forwarded-For",
           "--request-timeout", "600",
           "--limit-request-body", "0",
           "--log-to-terminal", "--access-log",
           "--startup-log"]
    for p in po["trusted_proxies"]:
        cmd += ["--trust-proxy", p]
    if os.geteuid() == 0:
        cmd += ["--user", "yoda-portal", "--group", "yoda-portal"]
    return cmd


def run(full: Dict[str, Any]) -> None:
    for d in ("sessions", "config", "monitor"):
        os.makedirs(os.path.join(paths.PORTAL_VAR, d), exist_ok=True)
    cmd = command(full)
    os.execv(cmd[0], cmd)
