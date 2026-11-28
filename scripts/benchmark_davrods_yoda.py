#!/usr/bin/env python3
"""Head-to-head DavRODS + Yoda benchmark: Stock iRODS vs irods-ng.

Measures latency (p50/p95), throughput (req/s & MiB/s), and backend RSS on a
351k-row Yoda catalog with a realistic mixture of:
  - DavRODS WebDAV catalog browsing (PROPFIND Depth 1 on root & 40-subdir folder)
  - Small files (20 x 4 KiB PUT, GET, HEAD, COPY/MOVE, DELETE)
  - Medium files (5 x 1 MiB PUT & GET with SHA-256 check)
  - Large files (2 x 16 MiB PUT & GET with SHA-256 check)
  - Concurrent mixed WebDAV workload (8 parallel clients: PROPFIND + small PUT/GET)
  - Yoda Portal ruleset operations (rule_browse_folder, rule_group_data, rule_search)
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import ssl
import statistics
import sys
import time
from typing import Any

import requests
import urllib3
from irods.rule import Rule
from irods.session import iRODSSession

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]


def make_prc_session(host: str, port: int, user: str, password: str) -> iRODSSession:
    ctx = ssl._create_unverified_context()
    return iRODSSession(
        host=host,
        port=port,
        user=user,
        password=password,
        zone="tempZone",
        authentication_scheme="pam_password",
        irods_client_server_negotiation="request_server_negotiation",
        irods_client_server_policy="CS_NEG_REQUIRE",
        irods_encryption_key_size=32,
        irods_encryption_salt_size=8,
        irods_encryption_num_hash_rounds=16,
        irods_encryption_algorithm="AES-256-CBC",
        irods_ssl_verify_server="none",
        ssl_context=ctx,
    )


def yoda_api_call(sess: iRODSSession, fn: str, params: dict[str, Any]) -> dict[str, Any]:
    import base64
    import zlib
    raw = json.dumps(params).encode("utf-8")
    encoded = base64.b64encode(zlib.compress(raw)).decode("ascii")
    rule_body = f'*x="{encoded}"\napi_{fn}(*x)\n'
    rule = Rule(
        sess,
        instance_name="irods_rule_engine_plugin-irods_rule_language-instance",
        body=rule_body,
        params={},
        output="ruleExecOut",
    )
    out = rule.execute()
    buf = out.MsParam_PI[0].inOutStruct.stdoutBuf.buf
    if isinstance(buf, bytes):
        text = buf.rstrip(b"\x00").decode("utf-8", errors="replace")
    else:
        text = str(buf).rstrip("\x00")
    return json.loads(text)


def run_benchmark(
    label: str,
    dav_url: str,
    dav_host: str,
    irods_host: str,
    irods_port: int,
    user: str,
    password: str,
) -> dict[str, Any]:
    auth = (user, password)
    base = dav_url.rstrip("/")
    dest_base = f"https://{dav_host}"
    base_hdrs = {"Host": dav_host}
    sess_http = requests.Session()
    sess_http.trust_env = False
    sess_http.verify = False
    sess_http.auth = auth
    sess_http.headers.update(base_hdrs)

    def hdrs(extra: dict[str, str] | None = None) -> dict[str, str]:
        h = dict(base_hdrs)
        if extra:
            h.update(extra)
        return h

    results: dict[str, Any] = {"label": label, "metrics": {}}
    m = results["metrics"]
    run_id = f"bench_{os.getpid()}_{int(time.time())}"
    rel_dir = f"/research-initial/{run_id}"
    test_dir = f"{base}{rel_dir}"

    # Warmup
    r = sess_http.request("PROPFIND", f"{base}/", headers=hdrs({"Depth": "1"}), timeout=30)
    assert r.status_code == 207, f"Warmup PROPFIND failed: {r.status_code} {r.text[:200]}"
    r = sess_http.request("MKCOL", f"{test_dir}/", timeout=30)
    assert r.status_code == 201, f"MKCOL failed: {r.status_code} {r.text[:200]}"

    try:
        # 1. DavRODS PROPFIND / (Depth 1) x 10
        lat = []
        for _ in range(10):
            t0 = time.perf_counter()
            r = sess_http.request("PROPFIND", f"{base}/", headers=hdrs({"Depth": "1"}), timeout=30)
            assert r.status_code == 207
            lat.append((time.perf_counter() - t0) * 1000.0)
        m["dav_propfind_root_ms"] = {"p50": round(pct(lat, 50), 1), "p95": round(pct(lat, 95), 1)}

        # 2. DavRODS PROPFIND /research-bench-001/ (40 subcollections) x 10
        lat = []
        for _ in range(10):
            t0 = time.perf_counter()
            r = sess_http.request("PROPFIND", f"{base}/research-bench-001/", headers=hdrs({"Depth": "1"}), timeout=30)
            assert r.status_code == 207 and "study-040" in r.text
            lat.append((time.perf_counter() - t0) * 1000.0)
        m["dav_propfind_40dirs_ms"] = {"p50": round(pct(lat, 50), 1), "p95": round(pct(lat, 95), 1)}

        # 3. Small files: 20 x 4 KiB PUT, HEAD, GET, DELETE
        small_payload = os.urandom(4 * 1024)
        small_sha = hashlib.sha256(small_payload).hexdigest()
        put_lat, head_lat, get_lat = [], [], []
        for i in range(20):
            url = f"{test_dir}/small_{i:02d}.bin"
            t0 = time.perf_counter()
            r = sess_http.put(url, data=small_payload, timeout=30)
            assert r.status_code in (200, 201, 204), f"small PUT failed: {r.status_code}"
            put_lat.append((time.perf_counter() - t0) * 1000.0)

        for i in range(20):
            url = f"{test_dir}/small_{i:02d}.bin"
            t0 = time.perf_counter()
            r = sess_http.head(url, timeout=30)
            assert r.status_code == 200
            head_lat.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            r = sess_http.get(url, timeout=30)
            assert r.status_code == 200 and hashlib.sha256(r.content).hexdigest() == small_sha
            get_lat.append((time.perf_counter() - t0) * 1000.0)

        # PROPFIND on folder with 20 files
        lat = []
        for _ in range(5):
            t0 = time.perf_counter()
            r = sess_http.request("PROPFIND", f"{test_dir}/", headers=hdrs({"Depth": "1"}), timeout=30)
            assert r.status_code == 207 and "small_19.bin" in r.text
            lat.append((time.perf_counter() - t0) * 1000.0)
        m["dav_propfind_20files_ms"] = {"p50": round(pct(lat, 50), 1), "p95": round(pct(lat, 95), 1)}

        m["dav_put_4k_ms"] = {"p50": round(pct(put_lat, 50), 1), "p95": round(pct(put_lat, 95), 1)}
        m["dav_head_4k_ms"] = {"p50": round(pct(head_lat, 50), 1), "p95": round(pct(head_lat, 95), 1)}
        m["dav_get_4k_ms"] = {"p50": round(pct(get_lat, 50), 1), "p95": round(pct(get_lat, 95), 1)}

        # COPY + MOVE + DELETE (5 files)
        cm_lat = []
        for i in range(5):
            src = f"{test_dir}/small_{i:02d}.bin"
            cp_dest = f"{dest_base}{rel_dir}/copy_{i:02d}.bin"
            mv_src = f"{test_dir}/copy_{i:02d}.bin"
            mv_dest = f"{dest_base}{rel_dir}/moved_{i:02d}.bin"
            t0 = time.perf_counter()
            r1 = sess_http.request("COPY", src, headers=hdrs({"Destination": cp_dest, "Overwrite": "T"}), timeout=30)
            assert r1.status_code in (201, 204), f"COPY failed: {r1.status_code}"
            r2 = sess_http.request("MOVE", mv_src, headers=hdrs({"Destination": mv_dest, "Overwrite": "T"}), timeout=30)
            assert r2.status_code in (201, 204), f"MOVE failed: {r2.status_code}"
            r3 = sess_http.delete(f"{test_dir}/moved_{i:02d}.bin", timeout=30)
            assert r3.status_code in (200, 204), f"DELETE failed: {r3.status_code}"
            cm_lat.append((time.perf_counter() - t0) * 1000.0)
        m["dav_copy_move_del_ms"] = {"p50": round(pct(cm_lat, 50), 1), "p95": round(pct(cm_lat, 95), 1)}

        # 4. Medium files: 5 x 1 MiB PUT & GET
        med_payload = os.urandom(1 * 1024 * 1024)
        med_sha = hashlib.sha256(med_payload).hexdigest()
        med_put, med_get = [], []
        for i in range(5):
            url = f"{test_dir}/med_{i}.bin"
            t0 = time.perf_counter()
            r = sess_http.put(url, data=med_payload, timeout=60)
            assert r.status_code in (200, 201, 204)
            med_put.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            r = sess_http.get(url, timeout=60)
            assert r.status_code == 200 and hashlib.sha256(r.content).hexdigest() == med_sha
            med_get.append((time.perf_counter() - t0) * 1000.0)
        m["dav_put_1m_ms"] = {"p50": round(pct(med_put, 50), 1), "mib_s": round(1.0 / (pct(med_put, 50) / 1000.0), 1)}
        m["dav_get_1m_ms"] = {"p50": round(pct(med_get, 50), 1), "mib_s": round(1.0 / (pct(med_get, 50) / 1000.0), 1)}

        # 5. Large files: 2 x 16 MiB PUT & GET
        lg_payload = os.urandom(16 * 1024 * 1024)
        lg_sha = hashlib.sha256(lg_payload).hexdigest()
        lg_put, lg_get = [], []
        for i in range(2):
            url = f"{test_dir}/large_{i}.bin"
            t0 = time.perf_counter()
            r = sess_http.put(url, data=lg_payload, timeout=120)
            assert r.status_code in (200, 201, 204), f"16M PUT failed: {r.status_code}"
            lg_put.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            r = sess_http.get(url, timeout=120)
            assert r.status_code == 200 and hashlib.sha256(r.content).hexdigest() == lg_sha
            lg_get.append((time.perf_counter() - t0) * 1000.0)
        m["dav_put_16m_ms"] = {"p50": round(pct(lg_put, 50), 1), "mib_s": round(16.0 / (pct(lg_put, 50) / 1000.0), 1)}
        m["dav_get_16m_ms"] = {"p50": round(pct(lg_get, 50), 1), "mib_s": round(16.0 / (pct(lg_get, 50) / 1000.0), 1)}

        # 6. Concurrent mixed WebDAV workload: 8 parallel workers x 6 ops (48 ops total)
        def worker(wid: int) -> list[float]:
            w_lat = []
            s = requests.Session()
            s.trust_env = False
            s.verify = False
            s.auth = auth
            s.headers.update(base_hdrs)
            for j in range(2):
                t0 = time.perf_counter()
                r = s.request("PROPFIND", f"{base}/research-bench-001/", headers=hdrs({"Depth": "1"}), timeout=30)
                assert r.status_code == 207
                w_lat.append((time.perf_counter() - t0) * 1000.0)

                u = f"{test_dir}/conc_{wid}_{j}.bin"
                t0 = time.perf_counter()
                r = s.put(u, data=small_payload, timeout=30)
                assert r.status_code in (200, 201, 204)
                w_lat.append((time.perf_counter() - t0) * 1000.0)

                t0 = time.perf_counter()
                r = s.get(u, timeout=30)
                assert r.status_code == 200 and len(r.content) == len(small_payload)
                w_lat.append((time.perf_counter() - t0) * 1000.0)
            return w_lat

        t_conc = time.perf_counter()
        conc_lats: list[float] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = [ex.submit(worker, i) for i in range(8)]
            for f in futs:
                conc_lats.extend(f.result())
        conc_wall = time.perf_counter() - t_conc
        m["dav_concurrent_8w"] = {
            "ops": len(conc_lats),
            "wall_s": round(conc_wall, 2),
            "req_s": round(len(conc_lats) / conc_wall, 1),
            "p50_ms": round(pct(conc_lats, 50), 1),
            "p95_ms": round(pct(conc_lats, 95), 1),
        }

        # 7. Yoda Portal ruleset operations over PRC (same 351k-row catalog)
        with make_prc_session(irods_host, irods_port, user, password) as prc:
            browse_lat, group_lat = [], []
            for _ in range(5):
                t0 = time.perf_counter()
                out = yoda_api_call(
                    prc,
                    "browse_folder",
                    {
                        "coll": "/tempZone/home/research-bench-001",
                        "sort_on": "name",
                        "sort_order": "asc",
                        "offset": 0,
                        "limit": 25,
                        "space": "Space.RESEARCH",
                    },
                )
                assert out.get("status") == "ok"
                browse_lat.append((time.perf_counter() - t0) * 1000.0)

                t0 = time.perf_counter()
                out2 = yoda_api_call(prc, "group_data", {})
                assert out2.get("status") == "ok"
                group_lat.append((time.perf_counter() - t0) * 1000.0)

            m["yoda_browse_folder_ms"] = {"p50": round(pct(browse_lat, 50), 1), "p95": round(pct(browse_lat, 95), 1)}
            m["yoda_group_data_ms"] = {"p50": round(pct(group_lat, 50), 1), "p95": round(pct(group_lat, 95), 1)}

    finally:
        # Clean up benchmark folder recursively
        sess_http.delete(f"{test_dir}/", timeout=60)

    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    ap.add_argument("--dav-url", default="https://127.0.0.1:8446")
    ap.add_argument("--dav-host", default="data.yoda")
    ap.add_argument("--irods-host", default="127.0.0.1")
    ap.add_argument("--irods-port", type=int, required=True)
    ap.add_argument("--user", default="researcher")
    ap.add_argument("--password", default="test")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    res = run_benchmark(
        args.label,
        args.dav_url,
        args.dav_host,
        args.irods_host,
        args.irods_port,
        args.user,
        args.password,
    )
    txt = json.dumps(res, indent=2)
    print(txt, flush=True)
    if args.out:
        with open(args.out, "w") as f:
            f.write(txt + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
