#!/usr/bin/env python3
"""Live test against the unmodified Stock Yoda Web Portal (HTTPS).

Logs into the Yoda portal as `researcher`, fetches CSRF token, and invokes
real Yoda portal API endpoints (/api/browse_folder, /api/group_data,
/api/research_collection_details, /api/search).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib3
import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def run_portal_test(base_url: str, username: str, password: str) -> None:
    s = requests.Session()
    s.verify = False

    def extract_csrf(html: str) -> str:
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html) or re.search(
            r"tokenValue:\s*'([^']+)'", html
        )
        return m.group(1) if m else ""

    # 1. GET /user/gate to obtain CSRF token
    r = s.get(f"{base_url}/user/gate", timeout=15, verify=False)
    assert r.status_code == 200, f"GET /user/gate failed: {r.status_code}"
    csrf = extract_csrf(r.text)

    # 2. POST /user/gate with username
    r = s.post(
        f"{base_url}/user/gate",
        data={"username": username, "csrf_token": csrf},
        headers={"Referer": f"{base_url}/user/gate"},
        allow_redirects=True,
        timeout=15,
        verify=False,
    )
    csrf = extract_csrf(r.text) or csrf

    # 3. POST /user/login with password
    t0 = time.monotonic()
    r = s.post(
        f"{base_url}/user/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        headers={"Referer": r.url},
        allow_redirects=True,
        timeout=20,
        verify=False,
    )
    login_ms = (time.monotonic() - t0) * 1000.0
    assert r.status_code == 200, f"POST /user/login failed: {r.status_code}"
    assert "/user/login" not in r.url and "/user/gate" not in r.url, (
        f"Login did not succeed (url={r.url})"
    )

    csrf = extract_csrf(r.text) or csrf
    print(f"  PASS  Yoda Portal login as {username} ({login_ms:.1f}ms)", flush=True)

    def api_post(fn: str, payload: dict) -> dict:
        t0 = time.monotonic()
        resp = s.post(
            f"{base_url}/api/{fn}",
            data={"data": json.dumps(payload), "csrf_token": csrf},
            headers={"X-CSRFToken": csrf, "Referer": f"{base_url}/research/"},
            timeout=30,
            verify=False,
        )
        ms = (time.monotonic() - t0) * 1000.0
        assert resp.status_code == 200, f"/api/{fn} returned {resp.status_code}: {resp.text[:200]}"
        body = resp.json()
        assert body.get("status") == "ok", f"/api/{fn} status != ok: {body}"
        return body, ms

    b, ms = api_post("browse_folder", {"coll": "/tempZone/home/research-bench-001", "offset": 0, "limit": 25})
    print(f"  PASS  Portal /api/browse_folder (total={b['data']['total']}, {ms:.1f}ms)", flush=True)

    g, ms = api_post("group_data", {})
    print(f"  PASS  Portal /api/group_data (categories={len(g['data']['group_hierarchy'])}, {ms:.1f}ms)", flush=True)

    d, ms = api_post("research_collection_details", {"path": "/tempZone/home/research-bench-001/study-001"})
    print(f"  PASS  Portal /api/research_collection_details (basename={d['data'].get('basename')}, {ms:.1f}ms)", flush=True)

    q, ms = api_post("search", {"search_string": "sample_005_010", "search_type": "filename", "offset": 0, "limit": 25})
    print(f"  PASS  Portal /api/search (total={q['data']['total']}, {ms:.1f}ms)", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="https://127.0.0.1:8445")
    ap.add_argument("--user", default="researcher")
    ap.add_argument("--password", default="test")
    args = ap.parse_args()
    run_portal_test(args.url, args.user, args.password)
    return 0


if __name__ == "__main__":
    sys.exit(main())
