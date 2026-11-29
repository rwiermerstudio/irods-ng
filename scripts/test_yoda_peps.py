#!/usr/bin/env python3
"""End-to-end verification of stock Yoda PEPs running on irods-ng.

Tests unmodified Yoda policies.py enforcement via rods-ctrl's PepDispatcher:
  1. /v1/peps manifest discovery
  2. Unlocked research folder: researcher create/mkdir/rename/delete ALLOWED
  3. Locked research folder (api_folder_lock):
       - researcher file create -> DENIED (pep_api_data_obj_create_pre)
       - researcher mkdir       -> DENIED (py_acPreprocForCollCreate)
       - researcher file delete -> DENIED (py_acDataDeletePolicy)
       - researcher file rename -> DENIED (py_acPreProcForObjRename)
       - rods admin write/del   -> ALLOWED
  4. Unlocked research folder (api_folder_unlock): researcher writes ALLOWED again
  5. ichmod (mod_access_control) in research space as researcher -> DENIED (pep_api_mod_access_control_pre)
  6. Latency overhead check (10 creates + 10 reads)
"""
from __future__ import annotations

import argparse
import base64
import json
import ssl
import statistics
import sys
import time
import zlib

import requests
from irods.access import iRODSAccess
from irods.rule import Rule
from irods.session import iRODSSession


def make_session(host: str, port: int, user: str, password: str, zone: str, auth: str) -> iRODSSession:
    ssl_ctx = ssl._create_unverified_context()
    return iRODSSession(
        host=host,
        port=port,
        user=user,
        password=password,
        zone=zone,
        authentication_scheme=auth,
        irods_client_server_negotiation="request_server_negotiation",
        irods_client_server_policy="CS_NEG_REQUIRE",
        irods_encryption_key_size=32,
        irods_encryption_salt_size=8,
        irods_encryption_num_hash_rounds=16,
        irods_encryption_algorithm="AES-256-CBC",
        irods_ssl_verify_server="none",
        ssl_context=ssl_ctx,
    )


def yoda_api_call(sess: iRODSSession, api_name: str, payload: dict) -> dict:
    raw = json.dumps(payload).encode("utf-8")
    b64 = base64.b64encode(zlib.compress(raw)).decode("ascii")
    rule = Rule(
        sess,
        instance_name="irods_rule_engine_plugin-irods_rule_language-instance",
        body=f'*x="{b64}"\n{api_name}(*x)\n',
        params={},
        output="ruleExecOut",
    )
    out = rule.execute()
    buf = out.MsParam_PI[0].inOutStruct.stdoutBuf.buf
    text = buf.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except Exception:
        return json.loads(zlib.decompress(base64.b64decode(text)).decode("utf-8"))


def expect_denied(label: str, fn) -> None:
    try:
        fn()
    except Exception as e:
        print(f"  [PASS] {label} denied as expected ({type(e).__name__})")
        return
    raise AssertionError(f"[FAIL] {label} was unexpectedly ALLOWED!")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18247)
    ap.add_argument("--rule-engine-url", default="http://127.0.0.1:18090")
    ap.add_argument("--zone", default="tempZone")
    args = ap.parse_args()

    # 1. Verify /v1/peps manifest
    if args.rule_engine_url.startswith("http"):
        r = requests.get(f"{args.rule_engine_url}/v1/peps", timeout=5)
        r.raise_for_status()
        manifest = r.json()
        peps = set(manifest["peps"])
        for req_pep in [
            "pep_api_data_obj_create_pre",
            "pep_api_mod_access_control_pre",
            "py_acPreprocForCollCreate",
            "py_acDataDeletePolicy",
            "py_acPreProcForObjRename",
            "pep_resource_modified_post",
        ]:
            assert req_pep in peps, f"Missing expected PEP {req_pep} in manifest"
        print(f"  [PASS] /v1/peps manifest discovered {len(peps)} hooks (version={manifest['version']})")

    admin = make_session(args.host, args.port, "rods", "rods", args.zone, "pam_password")
    user = make_session(args.host, args.port, "researcher", "test", args.zone, "pam_password")

    ts = int(time.time())
    test_coll = f"/{args.zone}/home/research-initial/pep_test_{ts}"

    try:
        # 2. Unlocked folder: all researcher operations allowed
        user.collections.create(test_coll)
        f1 = f"{test_coll}/existing.txt"
        with user.data_objects.open(f1, "w") as f:
            f.write(b"hello pep world")
        print("  [PASS] Unlocked folder: researcher mkdir + file create allowed")

        # 3. Lock folder via stock Yoda api_folder_lock
        res = yoda_api_call(user, "api_folder_lock", {"coll": test_coll})
        assert res.get("status") == "ok", f"api_folder_lock failed: {res}"
        print("  [PASS] api_folder_lock succeeded")

        # Locked folder denials for researcher
        expect_denied(
            "Locked folder: researcher file create (pep_api_data_obj_create_pre)",
            lambda: user.data_objects.open(f"{test_coll}/blocked.txt", "w").close(),
        )
        expect_denied(
            "Locked folder: researcher mkdir (py_acPreprocForCollCreate)",
            lambda: user.collections.create(f"{test_coll}/blocked_sub"),
        )
        expect_denied(
            "Locked folder: researcher file delete (py_acDataDeletePolicy)",
            lambda: user.data_objects.unlink(f1, force=True),
        )
        expect_denied(
            "Locked folder: researcher file rename (py_acPreProcForObjRename)",
            lambda: user.data_objects.move(f1, f"{test_coll}/renamed.txt"),
        )

        # rods admin is still allowed in locked folder
        admin_file = f"{test_coll}/admin_ok.txt"
        with admin.data_objects.open(admin_file, "w") as f:
            f.write(b"admin override")
        admin.data_objects.unlink(admin_file, force=True)
        print("  [PASS] Locked folder: rods admin create + delete allowed")

        # 4. Unlock folder via stock Yoda api_folder_unlock
        res = yoda_api_call(user, "api_folder_unlock", {"coll": test_coll})
        assert res.get("status") == "ok", f"api_folder_unlock failed: {res}"
        with user.data_objects.open(f"{test_coll}/after_unlock.txt", "w") as f:
            f.write(b"unlocked!")
        print("  [PASS] Unlocked folder: researcher file create allowed again")

        # 5. ichmod in research space as researcher -> denied by pep_api_mod_access_control_pre
        expect_denied(
            "Research space: researcher ichmod (pep_api_mod_access_control_pre)",
            lambda: user.acls.set(iRODSAccess("read", test_coll, "rods", args.zone)),
        )

        # 6. Quick latency check (10 creates + 10 reads with PEPs active)
        put_ms = []
        get_ms = []
        for i in range(10):
            p = f"{test_coll}/lat_{i}.bin"
            t0 = time.perf_counter()
            with user.data_objects.open(p, "w") as f:
                f.write(b"x" * 4096)
            put_ms.append((time.perf_counter() - t0) * 1000.0)
            t0 = time.perf_counter()
            with user.data_objects.open(p, "r") as f:
                _ = f.read()
            get_ms.append((time.perf_counter() - t0) * 1000.0)
        print(
            f"  [PERF] With PEPs active: 4 KiB PUT p50={statistics.median(put_ms):.1f} ms, "
            f"4 KiB GET p50={statistics.median(get_ms):.1f} ms"
        )
        print("ALL YODA PEP E2E CHECKS PASSED!")
        return 0
    finally:
        try:
            yoda_api_call(admin, "api_folder_unlock", {"coll": test_coll})
        except Exception:
            pass
        try:
            if admin.collections.exists(test_coll):
                admin.collections.remove(test_coll, recurse=True, force=True)
        except Exception:
            pass
        user.cleanup()
        admin.cleanup()


if __name__ == "__main__":
    sys.exit(main())
