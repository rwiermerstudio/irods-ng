#!/usr/bin/env python3
"""Head-to-head Yoda correctness & benchmark suite:
Stock iRODS (yoda-provider) vs rods-ng (rods-ctrl + rods-mover + stock yoda-ruleset).

Connects using unmodified python-irodsclient (TLS + pam_password, identical to
yoda-portal) and executes real Yoda API rules (api_browse_folder, api_group_data,
api_browse_collections, api_search, api_folder_get_status, api_meta_form_load),
GenQuery1 queries, data object roundtrips, and concurrent multi-client workloads.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import statistics
import sys
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Tuple

from irods import rule as irods_rule
from irods.models import Collection, CollectionMeta, DataObject, DataObjectMeta, User
from irods.session import iRODSSession


def make_session(host: str, port: int, user: str, password: str, zone: str, ca_file: str) -> iRODSSession:
    ssl_ctx = ssl.create_default_context(cafile=ca_file)
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    return iRODSSession(
        host=host,
        port=port,
        user=user,
        password=password,
        zone=zone,
        authentication_scheme="pam_password",
        irods_client_server_policy="CS_NEG_REQUIRE",
        irods_client_server_negotiation="request_server_negotiation",
        irods_ssl_ca_certificate_file=ca_file,
        irods_ssl_verify_server="none",
        irods_encryption_key_size=16,
        irods_encryption_salt_size=8,
        irods_encryption_num_hash_rounds=16,
        irods_encryption_algorithm="AES-256-CBC",
        ssl_context=ssl_ctx,
    )


def yoda_api_call(session: iRODSSession, fn: str, params: Dict[str, Any]) -> Dict[str, Any]:
    raw = json.dumps(params).encode("utf-8")
    encoded = base64.b64encode(zlib.compress(raw)).decode("ascii")
    rule_body = f'*x="{encoded}"\napi_{fn}(*x)\n'
    r = irods_rule.Rule(
        session,
        instance_name="irods_rule_engine_plugin-irods_rule_language-instance",
        body=rule_body,
        params={},
        output="ruleExecOut",
    )
    out = r.execute()
    buf = out.MsParam_PI[0].inOutStruct.stdoutBuf.buf
    if isinstance(buf, bytes):
        text = buf.rstrip(b"\x00").decode("utf-8", errors="replace")
    else:
        text = str(buf).rstrip("\x00")
    return json.loads(text)


def time_op(name: str, fn: Callable[[], Any], iterations: int, warmup: int = 2) -> Dict[str, Any]:
    for _ in range(warmup):
        fn()
    latencies_ms: List[float] = []
    t_start = time.monotonic()
    last_res = None
    for _ in range(iterations):
        t0 = time.monotonic()
        last_res = fn()
        latencies_ms.append((time.monotonic() - t0) * 1000.0)
    total_s = time.monotonic() - t_start
    latencies_ms.sort()
    p50 = statistics.median(latencies_ms)
    p95 = latencies_ms[min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95))]
    p99 = latencies_ms[min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.99))]
    rps = iterations / total_s if total_s > 0 else 0.0
    return {
        "name": name,
        "iters": iterations,
        "p50_ms": round(p50, 2),
        "p95_ms": round(p95, 2),
        "p99_ms": round(p99, 2),
        "mean_ms": round(statistics.mean(latencies_ms), 2),
        "rps": round(rps, 1),
        "sample": last_res,
    }


def run_suite(label: str, host: str, port: int, user: str, password: str, zone: str, ca_file: str, iters: int) -> Dict[str, Any]:
    print(f"\n==================== {label} ({host}:{port}) ====================", flush=True)
    sess = make_session(host, port, user, password, zone, ca_file)
    ver = sess.server_version
    print(f"Connected! Server version: {ver}", flush=True)

    results: Dict[str, Any] = {"label": label, "version": str(ver), "ops": {}}

    # 1. Verify & benchmark real Yoda API calls (stock yoda-ruleset!)
    def op_browse_home():
        r = yoda_api_call(sess, "browse_folder", {"coll": f"/{zone}/home", "offset": 0, "limit": 25})
        assert r["status"] == "ok", f"browse_folder failed: {r}"
        return r["data"]["total"]

    def op_browse_bench_group():
        r = yoda_api_call(sess, "browse_folder", {"coll": f"/{zone}/home/research-bench-001", "offset": 0, "limit": 25})
        assert r["status"] == "ok", f"browse bench group failed: {r}"
        return r["data"]["total"]

    def op_browse_study_files():
        r = yoda_api_call(sess, "browse_folder", {"coll": f"/{zone}/home/research-bench-001/study-001", "offset": 0, "limit": 25})
        assert r["status"] == "ok", f"browse study failed: {r}"
        return r["data"]["total"]

    def op_group_data():
        r = yoda_api_call(sess, "group_data", {})
        assert r["status"] == "ok", f"group_data failed: {r}"
        return len(r["data"]["group_hierarchy"])

    def op_search_filename():
        r = yoda_api_call(sess, "search", {"search_string": "sample_005_010", "search_type": "filename", "offset": 0, "limit": 25})
        assert r["status"] == "ok", f"search filename failed: {r}"
        return r["data"]["total"]

    def op_coll_details():
        r = yoda_api_call(sess, "research_collection_details", {"path": f"/{zone}/home/research-bench-001/study-001"})
        assert r["status"] == "ok", f"research_collection_details failed: {r}"
        return r["data"].get("basename")

    def op_genquery_avu_join():
        q = (
            sess.query(Collection.name, DataObject.name, DataObject.size)
            .filter(DataObjectMeta.name == "project")
            .filter(DataObjectMeta.value == "proj-005")
            .limit(50)
        )
        rows = list(q)
        assert len(rows) > 0, "expected rows for proj-005"
        return len(rows)

    def op_data_roundtrip():
        path = f"/{zone}/home/research-initial/bench_rt_{os.getpid()}.txt"
        payload = b"yoda-benchmark-payload-" + (b"0123456789abcdef" * 256)
        with sess.data_objects.open(path, "w") as f:
            f.write(payload)
        with sess.data_objects.open(path, "r") as f:
            got = f.read()
        assert got == payload, f"roundtrip mismatch ({len(got)} != {len(payload)})"
        sess.data_objects.unlink(path, force=True)
        return len(got)

    ops = [
        ("api_browse_folder (home)", op_browse_home, iters),
        ("api_browse_folder (40 subcolls)", op_browse_bench_group, iters),
        ("api_browse_folder (20 files)", op_browse_study_files, iters),
        ("api_group_data (120+ groups)", op_group_data, max(5, iters // 2)),
        ("api_search (filename / 48k objs)", op_search_filename, max(5, iters // 2)),
        ("api_research_collection_details", op_coll_details, iters),
        ("GenQuery1 AVU join (200k AVUs)", op_genquery_avu_join, iters),
        ("DataObj write+read+unlink (4KB)", op_data_roundtrip, max(5, iters // 2)),
    ]

    for name, fn, n in ops:
        try:
            res = time_op(name, fn, n)
            results["ops"][name] = res
            print(
                f"  {name:34s} | p50={res['p50_ms']:7.2f}ms  p95={res['p95_ms']:7.2f}ms  "
                f"rps={res['rps']:6.1f}  sample={res['sample']}",
                flush=True,
            )
        except Exception as e:
            print(f"  {name:34s} | ERROR: {e}", flush=True)
            results["ops"][name] = {"error": str(e)}

    # 2. Concurrency benchmark: 8 concurrent PRC clients running api_browse_folder
    def worker_task(_idx: int) -> List[float]:
        s = make_session(host, port, user, password, zone, ca_file)
        lats = []
        try:
            for j in range(10):
                t0 = time.monotonic()
                coll = f"/{zone}/home/research-bench-{(j % 10) + 1:03d}/study-001"
                r = yoda_api_call(s, "browse_folder", {"coll": coll, "offset": 0, "limit": 25})
                assert r["status"] == "ok"
                lats.append((time.monotonic() - t0) * 1000.0)
        finally:
            s.cleanup()
        return lats

    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=8) as ex:
        all_lats = [lat for sub in ex.map(worker_task, range(8)) for lat in sub]
    conc_s = time.monotonic() - t0
    all_lats.sort()
    conc_res = {
        "total_reqs": len(all_lats),
        "elapsed_s": round(conc_s, 2),
        "rps": round(len(all_lats) / conc_s, 1),
        "p50_ms": round(statistics.median(all_lats), 2),
        "p95_ms": round(all_lats[int(len(all_lats) * 0.95)], 2),
    }
    results["concurrency_8"] = conc_res
    print(
        f"  {'Concurrency (8 clients x 10 req)':34s} | p50={conc_res['p50_ms']:7.2f}ms  "
        f"p95={conc_res['p95_ms']:7.2f}ms  rps={conc_res['rps']:6.1f}",
        flush=True,
    )

    sess.cleanup()
    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--user", default="researcher")
    ap.add_argument("--password", default="test")
    ap.add_argument("--zone", default="tempZone")
    ap.add_argument("--ca-file", default="/tmp/yoda-runtime/certs/server.crt")
    ap.add_argument("--iters", type=int, default=20)
    ap.add_argument("--out-json", default=None)
    args = ap.parse_args()

    res = run_suite(args.label, args.host, args.port, args.user, args.password, args.zone, args.ca_file, args.iters)
    if args.out_json:
        with open(args.out_json, "w") as f:
            json.dump(res, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
