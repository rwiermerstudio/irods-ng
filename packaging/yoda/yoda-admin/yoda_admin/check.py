"""`yoda-admin check`: is this installation in a supported state?

Each check returns (status, message) with status ok | warn | fail. The report is what
a customer attaches to a support request. This prototype covers config, secrets,
installed versions, the zone version and the public endpoints; the full design adds
database settings, proxy headers and resource checks (design section 8).
"""
from __future__ import annotations

import json
import os
import ssl
import subprocess
import urllib.request
from typing import Any, Callable, Dict, List, Tuple

from . import __version__
from . import config as cfgmod
from . import paths, secrets

Result = Tuple[str, str, str]  # (check, status, message)


def _installed(component: str) -> str:
    f = os.path.join("/usr/share/yoda", component, "VERSION")
    if os.path.exists(paths.p(f)):
        with open(paths.p(f)) as fh:
            return fh.read().strip()
    return ""


def checks(raw: Dict[str, Any], with_zone: bool, with_http: bool) -> List[Result]:
    out: List[Result] = []
    errs = cfgmod.validate(raw, paths.RULESET_ROOT)
    out.append(("config", "fail" if errs else "ok", "; ".join(errs) or "valid"))
    full = cfgmod.with_defaults(raw)

    sp = secrets.problems()
    out.append(("secrets.permissions", "fail" if sp else "ok", "; ".join(sp) or "all secret files 0600/0640"))
    need = ["flask_secret_key"] if _installed("portal") else []
    if full["features"]["tokens"]:
        need.append("token_database_password")
    missing = [n for n in need if secrets.read(n) is None]
    out.append(("secrets.present", "fail" if missing else "ok",
                ("missing: " + ", ".join(missing)) if missing else "required secrets present"))

    versions = {c: _installed(c) for c in ("ruleset", "portal", "admin")}
    present = {c: v for c, v in versions.items() if v}
    distinct = {v.split("-")[0] for v in present.values()}
    out.append(("versions", "ok" if len(distinct) <= 1 else "fail",
                ", ".join(f"{c} {v}" for c, v in present.items()) or "no core component installed"))

    if with_zone:
        from . import zone
        try:
            st = zone.status(full)
            out.append(("zone.version", "ok" if not st["pending"] else "warn",
                        f"zone {st['zone']} at {st['version']}, release expects {st['latest']}"
                        + (f"; pending: {', '.join(st['pending'])}" if st["pending"] else "")))
        except Exception as e:  # noqa: BLE001 - report, never crash the report
            out.append(("zone.version", "fail", str(e)))

    if with_http:
        ctx = ssl.create_default_context()
        for name, host in (("portal", full["urls"]["portal"]),):
            url = f"https://{host}/user/gate"
            try:
                with urllib.request.urlopen(url, timeout=10, context=ctx) as r:
                    hsts = r.headers.get("Strict-Transport-Security")
                    out.append((f"http.{name}", "ok" if hsts else "warn",
                                f"{url} -> {r.status}" + ("" if hsts else ", no HSTS header")))
            except Exception as e:  # noqa: BLE001
                out.append((f"http.{name}", "fail", f"{url}: {e}"))
    return out


def report(results: List[Result], as_json: bool) -> int:
    if as_json:
        print(json.dumps({"yoda_admin": __version__,
                          "results": [{"check": c, "status": s, "message": m} for c, s, m in results]},
                         indent=2))
    else:
        for c, s, m in results:
            print(f"[{s.upper():4}] {c}: {m}")
    return 1 if any(s == "fail" for _c, s, _m in results) else 0
