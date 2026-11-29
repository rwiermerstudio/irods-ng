#!/usr/bin/env python3
"""Authentication checks for the rods-ctrl iRODS wire protocol, using unmodified
python-irodsclient (the client the Yoda portal uses).

Verifies that:
  * PAM (`pam_password`, legacy and 4.3 auth framework) accepts the catalog password
    and rejects a wrong one;
  * the `native` scheme accepts the temporary password handed out by a PAM login,
    on a fresh connection, in both legacy and 4.3 flows;
  * the `native` scheme rejects the real password (unless the server runs with
    RODS_NATIVE_PASSWORDS=1; only Argon2 hashes are stored by default),
    random passwords, and another user's temporary password.

Usage: test_auth_native.py --port 1247 --ca-file server.crt --user alice --password pw
"""
from __future__ import annotations

import argparse
import ssl
import sys

import irods.client_configuration as cfg
from irods.session import iRODSSession


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--port", type=int, default=1247)
    ap.add_argument("--zone", default="tempZone")
    ap.add_argument("--ca-file", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--other-user", default="rods", help="existing user the temp password must not unlock")
    args = ap.parse_args()

    ctx = ssl.create_default_context(cafile=args.ca_file)
    common = dict(
        host=args.host,
        port=args.port,
        zone=args.zone,
        client_server_negotiation="request_server_negotiation",
        client_server_policy="CS_NEG_REQUIRE",
        encryption_algorithm="AES-256-CBC",
        encryption_key_size=32,
        encryption_num_hash_rounds=16,
        encryption_salt_size=8,
        ssl_context=ctx,
    )
    failures = 0

    def login(scheme: str, password: str, legacy: bool, user: str = args.user, store=None) -> None:
        cfg.legacy_auth.force_legacy_auth = legacy
        with iRODSSession(authentication_scheme=scheme, user=user, password=password, **common) as s:
            if store is not None:
                s.pool.account.store_pw = store
            s.users.get(user)  # forces connect + authenticate

    def check(name: str, fn, expect_ok: bool = True) -> None:
        nonlocal failures
        try:
            fn()
            ok, err = True, ""
        except Exception as e:  # noqa: BLE001 - any failure counts as "rejected"
            ok, err = False, f"{type(e).__name__}: {e}"
        passed = ok == expect_ok
        failures += 0 if passed else 1
        detail = "" if passed else (f" ({err})" if err else " (unexpectedly succeeded)")
        print(f"{'PASS' if passed else 'FAIL'}  {name}{detail}", flush=True)

    for legacy in (True, False):
        tag = "legacy" if legacy else "4.3 framework"
        check(f"pam_password ({tag}) correct password", lambda: login("pam_password", args.password, legacy))
        check(
            f"pam_password ({tag}) wrong password rejected",
            lambda: login("pam_password", args.password + "x", legacy),
            expect_ok=False,
        )

    store: list[str] = []
    login("pam_password", args.password, True, store=store)
    temp = store[0] if store else ""
    if not temp:
        print("FAIL  PAM login did not hand out a temporary password")
        return 1

    for legacy in (True, False):
        tag = "legacy" if legacy else "4.3 framework"
        check(f"native ({tag}) PAM temporary password", lambda: login("native", temp, legacy))
        check(
            f"native ({tag}) real password rejected",
            lambda: login("native", args.password, legacy),
            expect_ok=False,
        )
        check(f"native ({tag}) random password rejected", lambda: login("native", "0" * 40, legacy), expect_ok=False)
        check(
            f"native ({tag}) temp password of {args.user} rejected for {args.other_user}",
            lambda: login("native", temp, legacy, user=args.other_user),
            expect_ok=False,
        )

    print(f"{'PASS' if failures == 0 else 'FAIL'}: {failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
