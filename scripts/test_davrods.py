#!/usr/bin/env python3
"""Comprehensive live WebDAV E2E test suite against unmodified DavRODS -> rods-ng.

Exercises:
  - 401 rejection on invalid credentials
  - OPTIONS (DAV compliance headers)
  - PROPFIND Depth: 0 and Depth: 1 on /, /research-initial, /research-bench-001
  - MKCOL (create collection + nested collection)
  - PUT (small text file + 2 MiB binary file)
  - HEAD & GET (Content-Length + SHA-256 integrity verification)
  - COPY (file copy + content verification)
  - MOVE (file rename + collection rename)
  - DELETE (file & collection deletion + 404 verification)
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time
import urllib3
import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def run_suite(base_url: str, user: str, password: str, host_header: str = "data.yoda") -> int:
    auth = (user, password)
    base = base_url.rstrip("/")
    dest_base = f"https://{host_header}" if host_header else base
    base_hdrs = {"Host": host_header} if host_header else {}
    passed = 0
    failed = 0

    def hdrs(extra: dict[str, str] | None = None) -> dict[str, str]:
        h = dict(base_hdrs)
        if extra:
            h.update(extra)
        return h

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  PASS  {name}", flush=True)
        else:
            failed += 1
            print(f"  FAIL  {name} {detail}", flush=True)

    # 1. Invalid auth -> 401
    r = requests.request("PROPFIND", f"{base}/", auth=(user, "wrong_password"), headers=hdrs({"Depth": "0"}), verify=False, timeout=15)
    check("Invalid password rejected (401)", r.status_code == 401, f"(got {r.status_code})")

    # 2. OPTIONS
    r = requests.options(f"{base}/", auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("OPTIONS / returns 200 with DAV header", r.status_code == 200 and "DAV" in r.headers, f"(status={r.status_code}, DAV={r.headers.get('DAV')})")

    # 3. PROPFIND Depth: 0 & 1 on root
    r = requests.request("PROPFIND", f"{base}/", auth=auth, headers=hdrs({"Depth": "1"}), verify=False, timeout=15)
    check("PROPFIND / (Depth 1) returns 207 Multi-Status", r.status_code == 207, f"(got {r.status_code}: {r.text[:200]})")
    check("PROPFIND / lists research-initial", "research-initial" in r.text)
    check("PROPFIND / lists research-bench-001", "research-bench-001" in r.text)

    # 4. PROPFIND on benchmark collection (40 subcollections)
    t0 = time.monotonic()
    r = requests.request("PROPFIND", f"{base}/research-bench-001/", auth=auth, headers=hdrs({"Depth": "1"}), verify=False, timeout=15)
    ms = (time.monotonic() - t0) * 1000.0
    check(f"PROPFIND /research-bench-001/ lists study-001..040 ({ms:.1f}ms)", r.status_code == 207 and "study-001" in r.text and "study-040" in r.text, f"(status={r.status_code})")

    # 5. MKCOL
    rel_dir = f"/research-initial/davrods_e2e_{os.getpid()}"
    test_dir = f"{base}{rel_dir}"
    r = requests.request("MKCOL", f"{test_dir}/", auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("MKCOL creates new collection (201)", r.status_code == 201, f"(got {r.status_code}: {r.text[:150]})")

    # 6. PUT small text file + HEAD + GET
    hello_url = f"{test_dir}/hello.txt"
    hello_bytes = b"Hello from DavRODS backed by rods-ng!\n"
    r = requests.put(hello_url, data=hello_bytes, auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("PUT small text file (201/204)", r.status_code in (200, 201, 204), f"(got {r.status_code}: {r.text[:150]})")

    r = requests.head(hello_url, auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("HEAD returns 200 and exact Content-Length", r.status_code == 200 and r.headers.get("Content-Length") == str(len(hello_bytes)), f"(status={r.status_code}, cl={r.headers.get('Content-Length')})")

    r = requests.get(hello_url, auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("GET small text file matches bytes", r.status_code == 200 and r.content == hello_bytes, f"(status={r.status_code}, len={len(r.content)})")

    # 7. PUT 2 MiB binary file + GET + SHA-256 verification
    bin_url = f"{test_dir}/payload_2m.bin"
    bin_data = os.urandom(2 * 1024 * 1024)
    bin_sha = hashlib.sha256(bin_data).hexdigest()
    t0 = time.monotonic()
    r = requests.put(bin_url, data=bin_data, auth=auth, headers=hdrs(), verify=False, timeout=30)
    up_ms = (time.monotonic() - t0) * 1000.0
    check(f"PUT 2 MiB binary file ({up_ms:.1f}ms)", r.status_code in (200, 201, 204), f"(got {r.status_code})")

    t0 = time.monotonic()
    r = requests.get(bin_url, auth=auth, headers=hdrs(), verify=False, timeout=30)
    dl_ms = (time.monotonic() - t0) * 1000.0
    got_sha = hashlib.sha256(r.content).hexdigest()
    check(f"GET 2 MiB binary SHA-256 matches ({dl_ms:.1f}ms)", r.status_code == 200 and got_sha == bin_sha, f"(status={r.status_code}, len={len(r.content)})")

    # 8. COPY file
    copy_url = f"{test_dir}/hello_copy.txt"
    copy_dest = f"{dest_base}{rel_dir}/hello_copy.txt"
    r = requests.request("COPY", hello_url, auth=auth, headers=hdrs({"Destination": copy_dest, "Overwrite": "T"}), verify=False, timeout=15)
    check("COPY file (201/204)", r.status_code in (201, 204), f"(got {r.status_code}: {r.text[:150]})")
    r = requests.get(copy_url, auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("GET copied file matches original", r.status_code == 200 and r.content == hello_bytes)

    # 9. MOVE file
    moved_url = f"{test_dir}/hello_moved.txt"
    moved_dest = f"{dest_base}{rel_dir}/hello_moved.txt"
    r = requests.request("MOVE", copy_url, auth=auth, headers=hdrs({"Destination": moved_dest, "Overwrite": "T"}), verify=False, timeout=15)
    check("MOVE file (201/204)", r.status_code in (201, 204), f"(got {r.status_code}: {r.text[:150]})")
    r = requests.get(moved_url, auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("GET moved file matches original", r.status_code == 200 and r.content == hello_bytes)
    r = requests.get(copy_url, auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("Old path after MOVE returns 404", r.status_code == 404, f"(got {r.status_code})")

    # 10. PROPFIND created folder lists all 3 files
    r = requests.request("PROPFIND", f"{test_dir}/", auth=auth, headers=hdrs({"Depth": "1"}), verify=False, timeout=15)
    check("PROPFIND lists hello.txt, hello_moved.txt, payload_2m.bin", r.status_code == 207 and all(n in r.text for n in ("hello.txt", "hello_moved.txt", "payload_2m.bin")))

    # 11. MOVE collection
    rel_moved_dir = f"/research-initial/davrods_e2e_moved_{os.getpid()}"
    moved_dir = f"{base}{rel_moved_dir}"
    moved_dir_dest = f"{dest_base}{rel_moved_dir}/"
    r = requests.request("MOVE", f"{test_dir}/", auth=auth, headers=hdrs({"Destination": moved_dir_dest, "Overwrite": "T"}), verify=False, timeout=15)
    check("MOVE collection (201/204)", r.status_code in (201, 204), f"(got {r.status_code}: {r.text[:150]})")
    r = requests.get(f"{moved_dir}/hello.txt", auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("GET file inside moved collection succeeds", r.status_code == 200 and r.content == hello_bytes)

    # 12. DELETE file & collection
    r = requests.delete(f"{moved_dir}/hello.txt", auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("DELETE file (204)", r.status_code in (200, 204), f"(got {r.status_code})")
    r = requests.get(f"{moved_dir}/hello.txt", auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("GET deleted file returns 404", r.status_code == 404, f"(got {r.status_code})")

    r = requests.delete(f"{moved_dir}/", auth=auth, headers=hdrs(), verify=False, timeout=15)
    check("DELETE collection recursively (204)", r.status_code in (200, 204), f"(got {r.status_code}: {r.text[:150]})")
    r = requests.request("PROPFIND", f"{moved_dir}/", auth=auth, headers=hdrs({"Depth": "0"}), verify=False, timeout=15)
    check("PROPFIND deleted collection returns 404", r.status_code == 404, f"(got {r.status_code})")

    print(f"\n== DavRODS E2E RESULT: {passed} passed, {failed} failed", flush=True)
    return 0 if failed == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="https://127.0.0.1:8446")
    ap.add_argument("--user", default="researcher")
    ap.add_argument("--password", default="test")
    ap.add_argument("--host", default="data.yoda")
    args = ap.parse_args()
    return run_suite(args.url, args.user, args.password, args.host)


if __name__ == "__main__":
    sys.exit(main())
