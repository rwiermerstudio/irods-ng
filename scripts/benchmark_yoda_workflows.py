#!/usr/bin/env python3
"""Benchmark typical Yoda workflows:
  1. Research -> Vault (multi-file package ingest, Yoda folder/manifest rules,
     server-side copy to Vault with Yoda vault AVUs/ACLs, vault metadata rules).
  2. Vault -> Research (server-side copy of package back to Research space,
     Yoda research file copy/move rules).
  3. Sizable Revisions (creating 100 Yoda revisions with full org_original_* AVUs,
     then benchmarking stock Yoda rules: api_revisions_search_on_filename,
     api_revisions_list, and api_revisions_restore).

Runs identically against Stock iRODS 5.0.2 + Yoda and irods-ng + Yoda.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import statistics
import ssl
import time
import uuid
import zlib
from typing import Any, Callable, Dict, List, Tuple

from irods.access import iRODSAccess
from irods.meta import iRODSMeta
from irods.rule import Rule
from irods.session import iRODSSession


def pct(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]


def bench_ms(fn: Callable[[], Any], n: int, warmup: int = 1) -> Dict[str, float]:
    for _ in range(warmup):
        fn()
    times: List[float] = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    return {
        "n": n,
        "p50": round(pct(times, 50), 1),
        "p95": round(pct(times, 95), 1),
        "mean": round(statistics.mean(times), 1),
    }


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


def yoda_api_call(sess: iRODSSession, api_name: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    raw = json.dumps(payload).encode("utf-8")
    b64 = base64.b64encode(zlib.compress(raw)).decode("ascii")
    body = f'*x="{b64}"\n{api_name}(*x)\n'
    rule = Rule(
        sess,
        instance_name="irods_rule_engine_plugin-irods_rule_language-instance",
        body=body,
        params={},
        output="ruleExecOut",
    )
    out = rule.execute()
    buf = out.MsParam_PI[0].inOutStruct.stdoutBuf.buf
    text = buf.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
    if text:
        try:
            decoded = json.loads(zlib.decompress(base64.b64decode(text)).decode("utf-8"))
            if isinstance(decoded, dict) and decoded.get("status") not in (None, "ok"):
                raise RuntimeError(f"{api_name} returned error: {decoded}")
            return decoded
        except RuntimeError:
            raise
        except Exception:
            try:
                return json.loads(text)
            except Exception:
                return {"raw": text}
    return {}


def put_bytes(sess: iRODSSession, path: str, data: bytes) -> None:
    with sess.data_objects.open(path, "w") as f:
        f.write(data)


def ensure_coll(sess: iRODSSession, path: str) -> None:
    if not sess.collections.exists(path):
        sess.collections.create(path, recurse=True)


def run_benchmark(args: argparse.Namespace) -> Dict[str, Any]:
    zone = args.zone
    ts = int(time.time())
    tag = f"wfbench_{ts}"

    research_group = "research-initial"
    vault_group = "vault-initial"
    research_root = f"/{zone}/home/{research_group}"
    vault_root = f"/{zone}/home/{vault_group}"
    rev_root = f"/{zone}/yoda/revisions/{research_group}"

    res_pkg = f"{research_root}/{tag}"
    vault_pkg = f"{vault_root}/{tag}[{ts}]"
    vault_orig = f"{vault_pkg}/original"
    restored_pkg = f"{research_root}/{tag}_from_vault"

    # File mix for the Research <-> Vault data package (25 files, ~10.1 MiB total)
    #   15 x 4 KiB (small metadata/scripts)
    #    8 x 256 KiB (medium tables/figures)
    #    2 x 4 MiB (large raw data)
    #  + 1 x yoda-metadata.json
    pkg_files: List[Tuple[str, bytes]] = []
    for i in range(15):
        pkg_files.append((f"docs/note_{i:02d}.txt", os.urandom(4 * 1024)))
    for i in range(8):
        pkg_files.append((f"tables/data_{i:02d}.csv", os.urandom(256 * 1024)))
    for i in range(2):
        pkg_files.append((f"raw/dataset_{i:02d}.bin", os.urandom(4 * 1024 * 1024)))
    meta_json = json.dumps({
        "links": [{"rel": "describedby", "href": "https://yoda.uu.nl/schemas/default-3/metadata.json"}],
        "Title": f"Benchmark Dataset {tag}",
        "Description": "Synthetic multi-file package for Research <-> Vault benchmark",
        "Data_Access_Restriction": "Open - freely retrievable",
        "License": "Creative Commons Attribution 4.0 International Public License",
    }, indent=2).encode("utf-8")
    pkg_files.append(("yoda-metadata.json", meta_json))
    total_pkg_bytes = sum(len(b) for _, b in pkg_files)

    metrics: Dict[str, Any] = {
        "package_files": len(pkg_files),
        "package_mib": round(total_pkg_bytes / (1024 * 1024), 2),
    }

    admin = make_session(args.host, args.port, "rods", args.admin_password, zone, args.admin_auth)
    user = make_session(args.host, args.port, "researcher", args.user_password, zone, args.user_auth)

    rev_coll_path = None
    try:
        # ------------------------------------------------------------------
        # 1. RESEARCH -> VAULT WORKFLOW
        # ------------------------------------------------------------------
        # 1A. Ingest 26-file multi-directory research package
        t0 = time.perf_counter()
        ensure_coll(user, f"{res_pkg}/docs")
        ensure_coll(user, f"{res_pkg}/tables")
        ensure_coll(user, f"{res_pkg}/raw")
        for rel, payload in pkg_files:
            put_bytes(user, f"{res_pkg}/{rel}", payload)
        t_ingest = (time.perf_counter() - t0) * 1000.0
        metrics["research_package_ingest_ms"] = round(t_ingest, 1)

        # 1B. Yoda Research Folder Rules (lock -> details -> manifest -> unlock)
        def do_lock_unlock() -> None:
            yoda_api_call(user, "api_folder_lock", {"coll": res_pkg})
            yoda_api_call(user, "api_folder_unlock", {"coll": res_pkg})

        metrics["yoda_folder_lock_unlock_ms"] = bench_ms(do_lock_unlock, n=5, warmup=1)
        metrics["yoda_research_manifest_ms"] = bench_ms(
            lambda: yoda_api_call(user, "api_research_manifest", {"coll": res_pkg, "empty_colls": False}),
            n=5,
            warmup=1,
        )

        # 1C. Secure Research Package -> Vault (server-side copy + Yoda Vault AVUs & ACLs)
        # Mirrors Yoda's folder_secure / copy_folder_to_vault workflow
        t0 = time.perf_counter()
        admin.acls.set(iRODSAccess("own", res_pkg, "rods", zone), recursive=True, admin=True)
        ensure_coll(admin, f"{vault_orig}/docs")
        ensure_coll(admin, f"{vault_orig}/tables")
        ensure_coll(admin, f"{vault_orig}/raw")
        admin.acls.set(iRODSAccess("own", vault_pkg, "rods", zone), recursive=True, admin=True)
        for rel, _ in pkg_files:
            admin.data_objects.copy(f"{res_pkg}/{rel}", f"{vault_orig}/{rel}")
        # Copy yoda-metadata.json to vault package root with timestamp
        admin.data_objects.copy(f"{res_pkg}/yoda-metadata.json", f"{vault_pkg}/yoda-metadata[{ts}].json")
        # Attach Yoda Vault AVUs
        vcoll = admin.collections.get(vault_pkg)
        vcoll.metadata.add("org_vault_status", "UNPUBLISHED")
        vcoll.metadata.add("org_data_package_reference", str(uuid.uuid4()))
        vcoll.metadata.add("org_action_log", json.dumps([str(ts), "secured", "rods"]))
        # Set Vault ACLs (read-only for research group, own for rods)
        admin.acls.set(iRODSAccess("read", vault_pkg, research_group, zone), recursive=True, admin=True)
        t_to_vault = (time.perf_counter() - t0) * 1000.0
        metrics["research_to_vault_copy_ms"] = round(t_to_vault, 1)
        metrics["research_to_vault_mib_s"] = round((total_pkg_bytes / (1024 * 1024)) / (t_to_vault / 1000.0), 1)

        # 1D. Yoda Vault inspection rules
        metrics["yoda_vault_details_ms"] = bench_ms(
            lambda: yoda_api_call(user, "api_vault_collection_details", {"path": vault_pkg}),
            n=5,
            warmup=1,
        )
        metrics["yoda_vault_sysmeta_ms"] = bench_ms(
            lambda: yoda_api_call(user, "api_vault_system_metadata", {"coll": vault_pkg}),
            n=5,
            warmup=1,
        )

        # ------------------------------------------------------------------
        # 2. VAULT -> RESEARCH WORKFLOW
        # ------------------------------------------------------------------
        # 2A. Copy entire Vault package back into Research space (mirrors rule_vault_copy_to_research)
        t0 = time.perf_counter()
        ensure_coll(user, f"{restored_pkg}/docs")
        ensure_coll(user, f"{restored_pkg}/tables")
        ensure_coll(user, f"{restored_pkg}/raw")
        admin.acls.set(iRODSAccess("own", restored_pkg, "rods", zone), recursive=True, admin=True)
        for rel, _ in pkg_files:
            admin.data_objects.copy(f"{vault_orig}/{rel}", f"{restored_pkg}/{rel}")
        admin.acls.set(iRODSAccess("own", restored_pkg, research_group, zone), recursive=True, admin=True)
        t_to_res = (time.perf_counter() - t0) * 1000.0
        metrics["vault_to_research_copy_ms"] = round(t_to_res, 1)
        metrics["vault_to_research_mib_s"] = round((total_pkg_bytes / (1024 * 1024)) / (t_to_res / 1000.0), 1)

        # 2B. Yoda Research file copy & move rules
        def do_file_copy_move() -> None:
            src = f"{res_pkg}/docs/note_00.txt"
            c1 = f"{res_pkg}/docs/note_00_copy.txt"
            c2 = f"{res_pkg}/tables/note_00_moved.txt"
            yoda_api_call(user, "api_research_file_copy", {"filepath": src, "new_filepath": c1, "overwrite": True})
            yoda_api_call(user, "api_research_file_move", {"filepath": c1, "new_filepath": c2, "overwrite": True})
            yoda_api_call(user, "api_research_file_delete", {"coll": f"{res_pkg}/tables", "file_name": "note_00_moved.txt"})

        metrics["yoda_file_copy_move_del_ms"] = bench_ms(do_file_copy_move, n=5, warmup=1)

        # ------------------------------------------------------------------
        # 3. SIZABLE REVISIONS WORKFLOW (100 Revisions)
        # ------------------------------------------------------------------
        # Create 100 real Yoda revisions (20 files x 5 revisions each) with full org_original_* AVUs
        # Mirrors Yoda's revision_create() in revisions.py
        docs_coll = admin.collections.get(f"{res_pkg}/docs")
        tables_coll = admin.collections.get(f"{res_pkg}/tables")
        rev_sources: List[Tuple[str, str, str, int]] = []  # (full_path, parent_coll, basename, coll_id)
        for i in range(15):
            rev_sources.append((f"{res_pkg}/docs/note_{i:02d}.txt", f"{res_pkg}/docs", f"note_{i:02d}.txt", docs_coll.id))
        for i in range(5):
            rev_sources.append((f"{res_pkg}/tables/data_{i:02d}.csv", f"{res_pkg}/tables", f"data_{i:02d}.csv", tables_coll.id))

        num_revs_per_file = args.revs_per_file  # default 5 -> 20 * 5 = 100 revisions
        total_revs = len(rev_sources) * num_revs_per_file
        rev_coll_docs = f"{rev_root}/{docs_coll.id}"
        rev_coll_tables = f"{rev_root}/{tables_coll.id}"
        rev_coll_path = [rev_coll_docs, rev_coll_tables]

        ensure_coll(admin, rev_root)
        admin.acls.set(iRODSAccess("own", rev_root, "rods", zone), admin=True)
        ensure_coll(admin, rev_coll_docs)
        ensure_coll(admin, rev_coll_tables)
        admin.acls.set(iRODSAccess("own", rev_coll_docs, "rods", zone), recursive=True, admin=True)
        admin.acls.set(iRODSAccess("own", rev_coll_tables, "rods", zone), recursive=True, admin=True)
        admin.acls.set(iRODSAccess("read", rev_coll_docs, research_group, zone), recursive=True, admin=True)
        admin.acls.set(iRODSAccess("read", rev_coll_tables, research_group, zone), recursive=True, admin=True)

        created_rev_ids: List[str] = []
        per_rev_times: List[float] = []
        t_rev_start = time.perf_counter()

        for rev_idx in range(num_revs_per_file):
            mod_ts = ts - (num_revs_per_file - rev_idx) * 3600
            iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(mod_ts))
            for src_path, parent_coll, basename, cid in rev_sources:
                tr0 = time.perf_counter()
                obj = admin.data_objects.get(src_path)
                rev_coll = f"{rev_root}/{cid}"
                rev_name = f"{basename}_{iso}researcher"
                rev_path = f"{rev_coll}/{rev_name}"
                admin.data_objects.copy(src_path, rev_path)
                rev_obj = admin.data_objects.get(rev_path)
                avus = [
                    iRODSMeta("org_original_data_id", str(obj.id)),
                    iRODSMeta("org_original_path", src_path),
                    iRODSMeta("org_original_coll_name", parent_coll),
                    iRODSMeta("org_original_data_name", basename),
                    iRODSMeta("org_original_data_owner_name", "researcher"),
                    iRODSMeta("org_original_coll_id", str(cid)),
                    iRODSMeta("org_original_modify_time", str(mod_ts)),
                    iRODSMeta("org_original_group_name", research_group),
                    iRODSMeta("org_original_filesize", str(obj.size)),
                ]
                for m in avus:
                    rev_obj.metadata.add(m.name, m.value)
                admin.acls.set(iRODSAccess("read", rev_path, research_group, zone), admin=True)
                per_rev_times.append((time.perf_counter() - tr0) * 1000.0)
                if basename == "note_00.txt":
                    created_rev_ids.append(str(rev_obj.id))

        t_rev_total = (time.perf_counter() - t_rev_start) * 1000.0
        metrics["revisions_created_count"] = total_revs
        metrics["revisions_create_total_s"] = round(t_rev_total / 1000.0, 2)
        metrics["revisions_create_rate_s"] = round(total_revs / (t_rev_total / 1000.0), 1)
        metrics["revisions_create_each_ms"] = {
            "p50": round(pct(per_rev_times, 50), 1),
            "p95": round(pct(per_rev_times, 95), 1),
        }

        # 3B. Stock Yoda Rule: api_revisions_search_on_filename
        metrics["yoda_revisions_search_ms"] = bench_ms(
            lambda: yoda_api_call(user, "api_revisions_search_on_filename", {
                "searchString": tag,
                "offset": 0,
                "limit": 25,
            }),
            n=10,
            warmup=1,
        )

        # 3C. Stock Yoda Rule: api_revisions_list (returns all 5 revisions + AVU enrichment)
        target_file = f"{res_pkg}/docs/note_00.txt"
        rev_list_res = yoda_api_call(user, "api_revisions_list", {"path": target_file})
        rev_count_found = len(rev_list_res.get("data", {}).get("revisions", []))
        metrics["yoda_revisions_list_found"] = rev_count_found
        metrics["yoda_revisions_list_ms"] = bench_ms(
            lambda: yoda_api_call(user, "api_revisions_list", {"path": target_file}),
            n=10,
            warmup=1,
        )

        # 3D. Stock Yoda Rule: api_revisions_restore
        restore_rev_id = created_rev_ids[0]
        restore_counter = [0]

        def do_restore() -> None:
            restore_counter[0] += 1
            fname = f"restored_note_{restore_counter[0]}.txt"
            yoda_api_call(user, "api_revisions_restore", {
                "revision_id": restore_rev_id,
                "overwrite": "restore_next_to",
                "coll_target": f"{res_pkg}/docs",
                "new_filename": fname,
            })

        metrics["yoda_revisions_restore_ms"] = bench_ms(do_restore, n=5, warmup=1)

    finally:
        # Clean up all temporary benchmark objects
        for p in [res_pkg, restored_pkg, vault_pkg]:
            try:
                if admin.collections.exists(p):
                    admin.collections.remove(p, recurse=True, force=True)
            except Exception:
                pass
        if rev_coll_path:
            for rp in rev_coll_path:
                try:
                    if admin.collections.exists(rp):
                        admin.collections.remove(rp, recurse=True, force=True)
                except Exception:
                    pass
        user.cleanup()
        admin.cleanup()

    return {"label": args.label, "metrics": metrics}


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--label", required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--zone", default="tempZone")
    p.add_argument("--admin-password", default="rods")
    p.add_argument("--user-password", default="test")
    p.add_argument(
        "--admin-auth",
        default="native",
        help="auth scheme for rods; use pam_password against irods-ng, whose native scheme only accepts PAM temporary passwords",
    )
    p.add_argument("--user-auth", default="pam_password")
    p.add_argument("--revs-per-file", type=int, default=5)
    p.add_argument("--out", required=True)
    args = p.parse_args()

    res = run_benchmark(args)
    with open(args.out, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
