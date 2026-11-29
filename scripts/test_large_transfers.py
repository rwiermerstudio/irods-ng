#!/usr/bin/env python3
"""Large-object regression tests for the rods-ctrl iRODS wire protocol, with unmodified
python-irodsclient.

Covers the follow-ups of the 2026-11-29 large-file benchmark:
  * server-side copy (DATA_OBJ_COPY) of an object bigger than the mover's 64 MiB request
    body limit must produce the same bytes, not an all-zero file with a correct-looking
    catalog checksum; copying onto an existing object as well;
  * python-irodsclient's default put/get for objects over 32 MiB (multi-threaded, using
    GET_FILE_DESCRIPTOR_INFO, replica tokens and REPLICA_CLOSE);
  * with --with-rules (needs rods-rule-engine): msiDataObjCopy and msiDataObjChksum on the
    same object, and a rule that runs longer than the old fixed 15 s timeout.

Every check reads the data back and compares sha256 with the source, and compares the
catalog checksum with the real one.

Usage: test_large_transfers.py --port 1247 --ca-file server.crt --user alice --password pw
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import ssl
import sys
import tempfile
import time

from irods.rule import Rule
from irods.session import iRODSSession


def sha256_file(path: str) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(4 << 20):
            h.update(b)
    return h.digest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--port", type=int, default=1247)
    ap.add_argument("--zone", default="tempZone")
    ap.add_argument("--ca-file", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--size-mib", type=int, default=80, help="test object size (default 80, over the 64 MiB mover limit)")
    ap.add_argument("--with-rules", action="store_true", help="also test msiDataObjCopy/msiDataObjChksum and a long rule")
    ap.add_argument("--long-rule-secs", type=int, default=20)
    args = ap.parse_args()

    ctx = ssl.create_default_context(cafile=args.ca_file)
    session = iRODSSession(
        host=args.host,
        port=args.port,
        zone=args.zone,
        user=args.user,
        password=args.password,
        authentication_scheme="pam_password",
        client_server_negotiation="request_server_negotiation",
        client_server_policy="CS_NEG_REQUIRE",
        encryption_algorithm="AES-256-CBC",
        encryption_key_size=32,
        encryption_num_hash_rounds=16,
        encryption_salt_size=8,
        ssl_context=ctx,
    )
    failures = 0

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal failures
        failures += 0 if cond else 1
        print(f"{'PASS' if cond else 'FAIL'}  {name}{'' if cond or not detail else f' ({detail})'}", flush=True)

    def attempt(name: str, fn) -> bool:
        try:
            fn()
            return True
        except Exception as e:  # noqa: BLE001
            check(name, False, f"{type(e).__name__}: {e}")
            return False

    coll = f"/{args.zone}/home/{args.user}/large-transfers-{os.getpid()}"
    session.collections.create(coll)
    tmp = tempfile.mkdtemp(prefix="large-transfers-")
    src_local = os.path.join(tmp, "src.bin")
    # Not a multiple of any chunk size, so the last partial chunk is exercised too.
    size = args.size_mib * 1024 * 1024 + 12345
    with open(src_local, "wb") as f:
        left = size
        while left:
            n = min(left, 4 << 20)
            f.write(os.urandom(n))
            left -= n
    want = sha256_file(src_local)
    want_irods = "sha2:" + base64.b64encode(want).decode()

    def verify(label: str, path: str) -> None:
        """Bytes read back over one stream, the catalog size and the catalog checksum."""
        obj = session.data_objects.get(path)
        check(f"{label}: catalog size", obj.size == size, f"{obj.size} != {size}")
        h = hashlib.sha256()
        with obj.open("r") as f:
            while b := f.read(4 << 20):
                h.update(b)
        check(f"{label}: bytes read back", h.digest() == want)
        check(f"{label}: catalog checksum", session.data_objects.chksum(path) == want_irods)

    try:
        src = f"{coll}/src.bin"
        if attempt("single-stream put", lambda: session.data_objects.put(src_local, src, num_threads=1)):
            verify("single-stream put", src)

            copy = f"{coll}/copy.bin"
            if attempt("DATA_OBJ_COPY", lambda: session.data_objects.copy(src, copy)):
                verify("DATA_OBJ_COPY", copy)
            # Onto an existing object: first make it something else, then copy over it.
            session.data_objects.unlink(copy, force=True)
            with session.data_objects.open(copy, "w") as f:
                f.write(b"old contents")
            if attempt("DATA_OBJ_COPY onto existing", lambda: session.data_objects.copy(src, copy, forceFlag="")):
                verify("DATA_OBJ_COPY onto existing", copy)

            empty = f"{coll}/empty.bin"
            with session.data_objects.open(empty, "w"):
                pass
            if attempt("DATA_OBJ_COPY empty", lambda: session.data_objects.copy(empty, f"{coll}/empty-copy.bin")):
                obj = session.data_objects.get(f"{coll}/empty-copy.bin")
                check("DATA_OBJ_COPY empty: size 0", obj.size == 0)

        mt = f"{coll}/multithreaded.bin"
        if attempt("default (multi-threaded) put", lambda: session.data_objects.put(src_local, mt)):
            verify("default (multi-threaded) put", mt)
            out = os.path.join(tmp, "mt-get.bin")
            if attempt("default (multi-threaded) get", lambda: session.data_objects.get(mt, out, num_threads=4)):
                check("default (multi-threaded) get: bytes", sha256_file(out) == want)
                os.unlink(out)

        if args.with_rules:
            rcopy = f"{coll}/msi-copy.bin"

            def run_rule(body: str, **kw):
                Rule(session, body=body, params={}, output="ruleExecOut",
                     instance_name="irods_rule_engine_plugin-irods_rule_language-instance", **kw).execute()

            if attempt("msiDataObjCopy", lambda: run_rule(
                f'test {{ msiDataObjCopy("{src}", "{rcopy}", "forceFlag=", *s); }}'
            )):
                verify("msiDataObjCopy", rcopy)
            out = {}

            def chksum_rule():
                r = Rule(session, body=f'test {{ msiDataObjChksum("{rcopy}", "forceChksum=", *c); writeLine("stdout", *c); }}',
                         params={}, output="ruleExecOut",
                         instance_name="irods_rule_engine_plugin-irods_rule_language-instance").execute()
                buf = r.MsParam_PI[0].inOutStruct.stdoutBuf.buf
                out["sum"] = (buf or b"").rstrip(b"\0").decode().strip()

            if attempt("msiDataObjChksum", chksum_rule):
                check("msiDataObjChksum: value", out.get("sum") == want_irods, f"{out.get('sum')!r}")

            t0 = time.time()
            if attempt(f"rule running {args.long_rule_secs} s", lambda: run_rule(
                f'test {{ msiSleep("{args.long_rule_secs}", "0"); }}'
            )):
                check(f"rule running {args.long_rule_secs} s returns when done", time.time() - t0 >= args.long_rule_secs - 1)
    finally:
        try:
            session.collections.remove(coll, recurse=True, force=True)
        except Exception as e:  # noqa: BLE001
            print(f"note: cleanup of {coll} failed: {e}")
        session.cleanup()
        for name in os.listdir(tmp):
            os.unlink(os.path.join(tmp, name))
        os.rmdir(tmp)

    print("OK" if not failures else f"{failures} check(s) failed", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
