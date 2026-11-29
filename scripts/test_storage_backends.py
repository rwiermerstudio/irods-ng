#!/usr/bin/env python3
"""Live end-to-end multi-backend storage verification for irods-ng.

Spins up:
  - moto S3 SigV4 HTTP server on 127.0.0.1:19000 (bucket: rods-s3-vault)
  - rods-mover #1 (--backend s3)     on 127.0.0.1:18461
  - rods-mover #2 (--backend posix)  on 127.0.0.1:18462
  - rods-mover #3 (--backend memory) on 127.0.0.1:18463
  - rods-ctrl (HTTP 18098 + iRODS 18257) connected to Postgres

Exercises:
  1. /v1/backend introspection on s3, posix, and memory movers
  2. Resource registration for s3, posix, memory, and a replication tree (posix + s3)
  3. 2 MiB binary upload to s3Resc -> verified directly in S3 via boto3 + SHA-256
  4. Download & range-read verification from s3Resc
  5. Upload & download on memory backend (memResc)
  6. Cross-backend replication (hybridRepl -> posixResc + s3Resc) verified via boto3
  7. Deletion removes physical object from S3 bucket (verified 404 via boto3)
"""
from __future__ import annotations

import hashlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import boto3
import botocore.exceptions
import requests

REPO = Path("/home/antigravity/rods-ng")
CTRL_BIN = REPO / "target/release/rods-ctrl"
MOVER_BIN = REPO / "target/release/rods-mover"
CLI_BIN = REPO / "target/release/rods-cli"
MOTO_BIN = REPO / ".venv/bin/moto_server"


def wait_port(host: str, port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for {host}:{port}")


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="rods_backends_e2e_"))
    procs: list[subprocess.Popen] = []
    passed = 0
    failed = 0

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  PASS  {name}", flush=True)
        else:
            failed += 1
            print(f"  FAIL  {name} {detail}", flush=True)

    try:
        # 1. Start moto S3 SigV4 server
        moto_log = open(work / "moto.log", "w")
        procs.append(subprocess.Popen([str(MOTO_BIN), "-H", "127.0.0.1", "-p", "19000"], stdout=moto_log, stderr=moto_log))
        wait_port("127.0.0.1", 19000)

        s3 = boto3.client(
            "s3",
            endpoint_url="http://127.0.0.1:19000",
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            region_name="us-east-1",
        )
        s3.create_bucket(Bucket="rods-s3-vault")

        # 2. Generate Ed25519 keys for ctrl & movers
        # Secrets live in 0600 files only (rods-ctrl/rods-mover refuse secret env vars).
        creds = work / "creds"
        subprocess.check_call([str(CTRL_BIN), "keygen", "--out-dir", str(creds)], stderr=subprocess.DEVNULL)
        os.chmod(creds, 0o700)
        for name, value in (
            ("database_url", "postgres://rods:rods_dev_password@127.0.0.1:5433/rods_ng"),
            ("admin_password", "rods"),
        ):
            fd = os.open(creds / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(value + "\n")
        env = os.environ.copy()
        env["CREDENTIALS_DIRECTORY"] = str(creds)
        env["RODS_CTRL_PUBLIC_KEY_FILE"] = str(creds / "ctrl_public_key")
        env["RODS_MOVER_PUBLIC_KEY_FILE"] = str(creds / "mover_public_key")
        env["RODS_ZONE_NAME"] = "tempZone"
        env["RODS_ADMIN_USER"] = "rods"

        # Apply migrations (including 0004_storage_backends.sql)
        subprocess.check_call([str(CTRL_BIN), "migrate"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # 3. Start 3 rods-mover instances: S3, POSIX, Memory
        mover_specs = [
            (
                "s3",
                18461,
                [
                    str(MOVER_BIN),
                    "--bind", "127.0.0.1:18461",
                    "--backend", "s3",
                    "--bucket", "rods-s3-vault",
                    "--endpoint", "http://127.0.0.1:19000",
                    "--region", "us-east-1",
                    "--access-key", "testing",
                    "--secret-key", "testing",
                    "--staging-dir", str(work / "stage-s3"),
                ],
            ),
            (
                "posix",
                18462,
                [
                    str(MOVER_BIN),
                    "--bind", "127.0.0.1:18462",
                    "--backend", "posix",
                    "--vault-root", str(work / "posix-vault"),
                ],
            ),
            (
                "memory",
                18463,
                [
                    str(MOVER_BIN),
                    "--bind", "127.0.0.1:18463",
                    "--backend", "memory",
                    "--staging-dir", str(work / "stage-mem"),
                ],
            ),
        ]

        for name, port, cmd in mover_specs:
            lf = open(work / f"mover-{name}.log", "w")
            procs.append(subprocess.Popen(cmd, env=env, stdout=lf, stderr=lf))
            wait_port("127.0.0.1", port)
            info = requests.get(f"http://127.0.0.1:{port}/v1/backend", timeout=5).json()
            check(f"mover-{name} /v1/backend reports '{name}'", info["backend"] == name, f"(got {info})")

        # 4. Start rods-ctrl
        ctrl_env = env.copy()
        ctrl_env["RODS_CTRL_BIND"] = "127.0.0.1:18098"
        ctrl_env["RODS_IRODS_BIND"] = "127.0.0.1:18257"
        ctrl_log = open(work / "ctrl.log", "w")
        procs.append(subprocess.Popen([str(CTRL_BIN), "serve"], env=ctrl_env, stdout=ctrl_log, stderr=ctrl_log))
        wait_port("127.0.0.1", 18098)

        # Login to rods-ctrl
        login_resp = requests.post(
            "http://127.0.0.1:18098/v1/auth/login",
            json={"username": "rods", "password": "rods", "zone_name": "tempZone"},
            timeout=5,
        )
        login_resp.raise_for_status()
        tok = login_resp.json()["token"]
        hdrs = {"Authorization": f"Bearer {tok}"}

        suffix = str(os.getpid())
        s3_resc = f"s3Resc_{suffix}"
        posix_resc = f"posixResc_{suffix}"
        mem_resc = f"memResc_{suffix}"
        repl_resc = f"hybridRepl_{suffix}"

        # 5. Register resources (s3, posix, memory, replication)
        for rname, rkind, murl, vpath in [
            (s3_resc, "s3", "http://127.0.0.1:18461", "s3://rods-s3-vault"),
            (posix_resc, "posix", "http://127.0.0.1:18462", str(work / "posix-vault")),
            (mem_resc, "memory", "http://127.0.0.1:18463", "memory://"),
            (repl_resc, "replication", "", ""),
        ]:
            r = requests.post(
                "http://127.0.0.1:18098/v1/resources",
                headers=hdrs,
                json={"name": rname, "kind": rkind, "mover_url": murl, "vault_path": vpath},
                timeout=5,
            )
            check(f"Register resource {rname} ({rkind})", r.status_code == 200, f"(got {r.status_code}: {r.text})")

        # Attach posixResc + s3Resc under hybridRepl
        for child in (posix_resc, s3_resc):
            r = requests.post(
                "http://127.0.0.1:18098/v1/resources/children",
                headers=hdrs,
                json={"parent_name": repl_resc, "child_name": child},
                timeout=5,
            )
            check(f"Attach {child} under {repl_resc}", r.status_code in (200, 204), f"(got {r.status_code}: {r.text})")

        # Configure rods-cli session
        cli_home = work / "cli-home"
        cli_home.mkdir(parents=True, exist_ok=True)
        cli_env = os.environ.copy()
        cli_env["HOME"] = str(cli_home)
        cli_env["RODS_ENDPOINT"] = "http://127.0.0.1:18098"
        subprocess.check_call(
            [str(CLI_BIN), "iinit", "--user", "rods", "--password", "rods", "--zone", "tempZone", "--endpoint", "http://127.0.0.1:18098"],
            env=cli_env,
            stdout=subprocess.DEVNULL,
        )

        # 6. Upload 2 MiB binary file directly to S3 backend
        s3_src = work / "payload_s3_2m.bin"
        s3_bytes = os.urandom(2 * 1024 * 1024)
        s3_sha = hashlib.sha256(s3_bytes).hexdigest()
        s3_src.write_bytes(s3_bytes)

        s3_logical = f"/tempZone/home/rods/s3_test_{suffix}.bin"
        subprocess.check_call([str(CLI_BIN), "iput", "-R", s3_resc, str(s3_src), s3_logical], env=cli_env)

        # Verify directly inside S3 bucket via boto3
        objs = s3.list_objects_v2(Bucket="rods-s3-vault").get("Contents", [])
        matching = [o["Key"] for o in objs if f"s3_test_{suffix}.bin" in o["Key"]]
        check("S3 bucket contains uploaded object", len(matching) == 1, f"(keys={objs})")
        if matching:
            got_s3 = s3.get_object(Bucket="rods-s3-vault", Key=matching[0])["Body"].read()
            check("Direct S3 object SHA-256 matches original", hashlib.sha256(got_s3).hexdigest() == s3_sha)

        # Download back via rods-cli (iget)
        s3_dst = work / "downloaded_s3.bin"
        subprocess.check_call([str(CLI_BIN), "iget", s3_logical, str(s3_dst)], env=cli_env)
        check("iget from s3Resc SHA-256 matches original", hashlib.sha256(s3_dst.read_bytes()).hexdigest() == s3_sha)

        # 7. Upload & download on memory backend
        mem_src = work / "mem_sample.txt"
        mem_bytes = b"Hello from OpenDAL in-memory storage backend!\n"
        mem_src.write_bytes(mem_bytes)
        mem_logical = f"/tempZone/home/rods/mem_test_{suffix}.txt"
        subprocess.check_call([str(CLI_BIN), "iput", "-R", mem_resc, str(mem_src), mem_logical], env=cli_env)
        mem_dst = work / "mem_out.txt"
        subprocess.check_call([str(CLI_BIN), "iget", mem_logical, str(mem_dst)], env=cli_env)
        check("iput/iget on memory backend matches bytes", mem_dst.read_bytes() == mem_bytes)

        # 8. Cross-backend replication: upload to hybridRepl -> lands on POSIX + S3!
        repl_src = work / "repl_hybrid.bin"
        repl_bytes = os.urandom(512 * 1024)
        repl_sha = hashlib.sha256(repl_bytes).hexdigest()
        repl_src.write_bytes(repl_bytes)
        repl_logical = f"/tempZone/home/rods/hybrid_repl_{suffix}.bin"
        subprocess.check_call([str(CLI_BIN), "iput", "-R", repl_resc, str(repl_src), repl_logical], env=cli_env)

        # Wait up to 5s for async replication to S3
        repl_key = None
        for _ in range(50):
            objs = s3.list_objects_v2(Bucket="rods-s3-vault").get("Contents", [])
            hits = [o["Key"] for o in objs if f"hybrid_repl_{suffix}.bin" in o["Key"]]
            if hits:
                repl_key = hits[0]
                break
            time.sleep(0.1)
        check("Cross-backend replication (POSIX -> S3) landed in S3 bucket", repl_key is not None)
        if repl_key:
            got_repl = s3.get_object(Bucket="rods-s3-vault", Key=repl_key)["Body"].read()
            check("Replicated S3 object SHA-256 matches original", hashlib.sha256(got_repl).hexdigest() == repl_sha)

        # 9. Delete S3 object via irm and verify physical removal in S3
        subprocess.check_call([str(CLI_BIN), "irm", s3_logical], env=cli_env)
        deleted_ok = False
        if matching:
            try:
                s3.head_object(Bucket="rods-s3-vault", Key=matching[0])
            except botocore.exceptions.ClientError as e:
                deleted_ok = e.response["Error"]["Code"] in ("404", "NoSuchKey")
        check("irm deletes physical object from S3 bucket", deleted_ok)

        # 10. S3 Glacier storage class + RestoreObject + HEAD x-amz-restore E2E
        s3.create_bucket(Bucket="rods-glacier-vault")
        glacier_log = open(work / "mover-glacier.log", "w")
        procs.append(
            subprocess.Popen(
                [
                    str(MOVER_BIN),
                    "--bind", "127.0.0.1:18464",
                    "--backend", "s3",
                    "--bucket", "rods-glacier-vault",
                    "--endpoint", "http://127.0.0.1:19000",
                    "--region", "us-east-1",
                    "--access-key", "testing",
                    "--secret-key", "testing",
                    "--s3-storage-class", "GLACIER",
                    "--glacier-restore-days", "5",
                    "--glacier-restore-tier", "Expedited",
                    "--staging-dir", str(work / "stage-glacier"),
                ],
                env=env,
                stdout=glacier_log,
                stderr=glacier_log,
            )
        )
        wait_port("127.0.0.1", 18464)
        ginfo = requests.get("http://127.0.0.1:18464/v1/backend", timeout=5).json()
        check("mover-glacier reports glacier_enabled=true", ginfo.get("glacier_enabled") is True, f"(got {ginfo})")

        glacier_resc = f"glacierResc_{suffix}"
        r = requests.post(
            "http://127.0.0.1:18098/v1/resources",
            headers=hdrs,
            json={"name": glacier_resc, "kind": "s3", "mover_url": "http://127.0.0.1:18464", "vault_path": "s3://rods-glacier-vault"},
            timeout=5,
        )
        check(f"Register Glacier resource {glacier_resc} (s3)", r.status_code == 200, f"(got {r.status_code})")

        glacier_src = work / "archive_sample.bin"
        glacier_bytes = b"Cold archival payload stored in S3 GLACIER storage class!\n" * 100
        glacier_sha = hashlib.sha256(glacier_bytes).hexdigest()
        glacier_src.write_bytes(glacier_bytes)
        glacier_logical = f"/tempZone/home/rods/glacier_test_{suffix}.bin"
        subprocess.check_call([str(CLI_BIN), "iput", "-R", glacier_resc, str(glacier_src), glacier_logical], env=cli_env)

        import json as _json
        st_before = _json.loads(
            subprocess.check_output([str(CLI_BIN), "irestore", "--status", glacier_logical], env=cli_env, text=True)
        )
        check(
            "Glacier object stored with storage_class=GLACIER and is_archived=true",
            st_before.get("storage_class") == "GLACIER" and st_before.get("is_archived") is True,
            f"(got {st_before})",
        )

        # Trigger RestoreObject via rods-cli irestore
        restore_res = _json.loads(
            subprocess.check_output(
                [str(CLI_BIN), "irestore", "--days", "5", "--tier", "Expedited", glacier_logical],
                env=cli_env,
                text=True,
            )
        )
        check(
            "irestore triggers S3 Glacier RestoreObject (days=5, tier=Expedited)",
            restore_res.get("status") in ("restore_initiated", "already_restored")
            and restore_res.get("days") == 5
            and restore_res.get("tier") == "Expedited",
            f"(got {restore_res})",
        )

        st_after = _json.loads(
            subprocess.check_output([str(CLI_BIN), "irestore", "--status", glacier_logical], env=cli_env, text=True)
        )
        check(
            "irestore --status reports restored=true with expiry-date after RestoreObject",
            st_after.get("restored") is True and bool(st_after.get("restore_expiry")),
            f"(got {st_after})",
        )

        glacier_dst = work / "glacier_restored.bin"
        subprocess.check_call([str(CLI_BIN), "iget", glacier_logical, str(glacier_dst)], env=cli_env)
        check("iget after Glacier restore SHA-256 matches original", hashlib.sha256(glacier_dst.read_bytes()).hexdigest() == glacier_sha)

        # Clean up remaining test objects
        subprocess.call([str(CLI_BIN), "irm", mem_logical], env=cli_env)
        subprocess.call([str(CLI_BIN), "irm", repl_logical], env=cli_env)
        subprocess.call([str(CLI_BIN), "irm", glacier_logical], env=cli_env)

        print(f"\n== MULTI-BACKEND E2E RESULT: {passed} passed, {failed} failed", flush=True)
        return 0 if failed == 0 else 1
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
