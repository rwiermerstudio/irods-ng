#!/usr/bin/env python3
"""Comprehensive End-to-End Test Suite for Yoda + DavRODS + iCommands on irods-ng.

Exercises the complete research data management lifecycle across HTTP REST (rods-cli),
DavRODS WebDAV (port 443 -> NATIVE_PROT :1247), and Yoda Ruleset / PEPs (PRC :1247):

  Stage 1: User & group creation, authentication, and workspace isolation
  Stage 2: Rights delegation (read-only -> write), ACL inheritance, & Yoda ichmod PEP
  Stage 3: Collaborative workspace editing via DavRODS (MKCOL, PUT, GET, COPY, MOVE, DELETE) + AVUs/GenQuery2
  Stage 4: Yoda folder lock/unlock & PEP mutation protection via DavRODS
  Stage 5: Vault promotion (Research -> Vault), SHA-256 integrity, vault immutability, & Yoda vault APIs
  Stage 6: Vault -> Research copy-back, tickets (iticket), logical quotas (iquota), & trash (irm/irmtrash)
  Stage 7: Structured Audit verification (/v1/audit/stats + JSONL multi-route/multi-actor assertions)
  Cleanup: Idempotent removal of all test collections, vault packages, groups, and users
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import zlib
from typing import Any

import requests
import urllib3
from irods.access import iRODSAccess
from irods.rule import Rule
from irods.session import iRODSSession

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class E2ERunner:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.zone = args.zone
        self.cli = args.rods_cli
        self.ctrl_url = args.ctrl_url.rstrip("/")
        self.dav_url = args.dav_url.rstrip("/")
        self.dav_host = args.dav_host
        self.dest_base = f"https://{self.dav_host}" if self.dav_host else self.dav_url
        self.base_hdrs = {"Host": self.dav_host} if self.dav_host else {}
        self.passed = 0
        self.failed = 0
        self.ts = int(time.time())
        self.alice = f"e2e_alice_{self.ts}"
        self.bob = f"e2e_bob_{self.ts}"
        self.group = f"research-e2e-{self.ts}"
        self.vault_group = f"vault-e2e-{self.ts}"
        self.research_coll = f"/{self.zone}/home/{self.group}"
        self.vault_coll = f"/{self.zone}/home/{self.vault_group}"
        self.admin_token = ""

    def check(self, name: str, cond: bool, detail: str = "") -> None:
        if cond:
            self.passed += 1
            print(f"  [PASS] {name}", flush=True)
        else:
            self.failed += 1
            print(f"  [FAIL] {name} {detail}", flush=True)

    def hdrs(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        h = dict(self.base_hdrs)
        if extra:
            h.update(extra)
        return h

    def cli_run(self, cli_args: list[str], env_override: dict[str, str] | None = None, check_rc: bool = True) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env["RODS_ENDPOINT"] = self.ctrl_url
        env["RODS_ZONE_NAME"] = self.zone
        if env_override:
            env.update(env_override)
        p = subprocess.run([self.cli] + cli_args, env=env, capture_output=True, text=True, timeout=60)
        if check_rc and p.returncode != 0:
            raise RuntimeError(f"rods-cli {cli_args} failed ({p.returncode}): {p.stderr.strip()} {p.stdout.strip()}")
        return p

    def make_prc(self, user: str, password: str, auth_scheme: str = "pam_password") -> iRODSSession:
        ctx = ssl._create_unverified_context()
        return iRODSSession(
            host=self.args.irods_host,
            port=self.args.irods_port,
            user=user,
            password=password,
            zone=self.zone,
            authentication_scheme=auth_scheme,
            irods_client_server_negotiation="request_server_negotiation",
            irods_client_server_policy="CS_NEG_REQUIRE",
            irods_encryption_key_size=32,
            irods_encryption_salt_size=8,
            irods_encryption_num_hash_rounds=16,
            irods_encryption_algorithm="AES-256-CBC",
            irods_ssl_verify_server="none",
            ssl_context=ctx,
        )

    def yoda_api(self, sess: iRODSSession, api_name: str, payload: dict[str, Any]) -> dict[str, Any]:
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
        text = buf.rstrip(b"\x00").decode("utf-8", errors="replace").strip() if isinstance(buf, bytes) else str(buf).strip()
        if not text:
            return {}
        try:
            return json.loads(text)
        except Exception:
            return json.loads(zlib.decompress(base64.b64decode(text)).decode("utf-8"))

    def dav_req(self, method: str, rel_path: str, user: str, password: str, **kwargs: Any) -> requests.Response:
        extra_hdrs = kwargs.pop("headers", None)
        url = f"{self.dav_url}/{rel_path.lstrip('/')}"
        return requests.request(
            method,
            url,
            auth=(user, password),
            headers=self.hdrs(extra_hdrs),
            verify=False,
            timeout=30,
            **kwargs,
        )

    def run(self) -> int:
        print(f"=== Yoda + DavRODS + iCommands Full E2E Suite (ts={self.ts}) ===", flush=True)

        # Authenticate admin CLI
        self.cli_run([
            "iinit", "--endpoint", self.ctrl_url, "--zone", self.zone,
            "--user", self.args.admin_user, "--password", self.args.admin_password,
        ])
        env_out = self.cli_run(["ienv"]).stdout
        sess_file = [l.split(" - ", 1)[1].strip() for l in env_out.splitlines() if l.startswith("irods_session_file")][0]
        with open(sess_file) as sf:
            self.admin_token = json.load(sf)["token"]

        admin_prc = self.make_prc(self.args.admin_user, self.args.admin_password, "pam_password")
        alice_prc: iRODSSession | None = None

        try:
            # ------------------------------------------------------------------
            # STAGE 1: User & Group Creation, Auth, & Workspace Isolation
            # ------------------------------------------------------------------
            print("\n[Stage 1] User & Group Creation, Authentication & Isolation", flush=True)
            self.cli_run(["iadmin", "mkuser", self.alice, self.args.user_password, "user"])
            self.cli_run(["iadmin", "mkuser", self.bob, self.args.user_password, "user"])
            lu_out = self.cli_run(["iadmin", "lu"]).stdout
            self.check("Created users e2e_alice and e2e_bob", self.alice in lu_out and self.bob in lu_out)

            self.cli_run(["iadmin", "mkgroup", self.group])
            self.cli_run(["iadmin", "mkgroup", self.vault_group])
            self.cli_run(["imeta", "add", "-u", self.group, "category", "test-automation", ""])
            self.cli_run(["imeta", "add", "-u", self.group, "subcategory", "initial", ""])
            self.cli_run(["imeta", "add", "-u", self.vault_group, "category", "test-automation", ""])
            self.cli_run(["iadmin", "atg", self.group, self.alice])
            self.cli_run(["imkdir", "-p", self.research_coll])
            self.cli_run(["imkdir", "-p", self.vault_coll])
            self.cli_run(["ichmod", "-r", "inherit", self.research_coll])
            self.cli_run(["ichmod", "-r", "own", self.group, self.research_coll])
            self.cli_run(["ichmod", "-r", "read", self.group, self.vault_coll])

            # Invalid password rejected by DavRODS
            r = self.dav_req("PROPFIND", "/", self.alice, "wrong_pw", headers={"Depth": "0"})
            self.check("DavRODS rejects invalid password (401)", r.status_code == 401, f"(got {r.status_code})")

            # Alice sees her group workspace via DavRODS
            r = self.dav_req("PROPFIND", f"/{self.group}/", self.alice, self.args.user_password, headers={"Depth": "1"})
            self.check("e2e_alice PROPFIND on research workspace succeeds (207)", r.status_code == 207, f"(got {r.status_code})")

            # Bob (non-member) is isolated from Alice's workspace
            r = self.dav_req("PUT", f"/{self.group}/intrusion.txt", self.bob, self.args.user_password, data=b"nope")
            self.check("Non-member e2e_bob blocked from writing to workspace", r.status_code in (401, 403, 404, 409, 500), f"(got {r.status_code})")

            # ------------------------------------------------------------------
            # STAGE 2: Rights Delegation, ACL Inheritance & Yoda PEP Check
            # ------------------------------------------------------------------
            print("\n[Stage 2] Rights Delegation, ACL Inheritance & Yoda ichmod PEP", flush=True)
            seed_bytes = b"Initial workspace document by Alice.\n"
            r = self.dav_req("PUT", f"/{self.group}/readme.txt", self.alice, self.args.user_password, data=seed_bytes)
            self.check("e2e_alice seeds readme.txt via DavRODS", r.status_code in (200, 201, 204), f"(got {r.status_code})")

            # Delegate read-only rights to Bob
            self.cli_run(["ichmod", "-r", "read", self.bob, self.research_coll])
            r = self.dav_req("GET", f"/{self.group}/readme.txt", self.bob, self.args.user_password)
            self.check("Read-delegated e2e_bob can GET readme.txt (200)", r.status_code == 200 and r.content == seed_bytes, f"(got {r.status_code})")
            r = self.dav_req("PUT", f"/{self.group}/bob_readonly_fail.txt", self.bob, self.args.user_password, data=b"blocked")
            self.check("Read-delegated e2e_bob cannot PUT into workspace", r.status_code in (403, 409, 500), f"(got {r.status_code})")

            # Promote Bob to write access
            self.cli_run(["iadmin", "atg", self.group, self.bob])
            self.cli_run(["ichmod", "-r", "write", self.bob, self.research_coll])
            bob_bytes = b"Collaborative analysis from Bob.\n"
            r = self.dav_req("PUT", f"/{self.group}/bob_notes.txt", self.bob, self.args.user_password, data=bob_bytes)
            self.check("Write-promoted e2e_bob can PUT bob_notes.txt", r.status_code in (200, 201, 204), f"(got {r.status_code})")

            # Verify Yoda PEP denies non-admin ichmod in research space
            alice_prc = self.make_prc(self.alice, self.args.user_password, "pam_password")
            ichmod_denied = False
            try:
                alice_prc.permissions.set(iRODSAccess("read", f"{self.research_coll}/readme.txt", self.bob, self.zone))
            except Exception:
                ichmod_denied = True
            self.check("Yoda PEP blocks non-admin ichmod in research space", ichmod_denied)

            # ------------------------------------------------------------------
            # STAGE 3: Collaborative Workspace Editing via DavRODS + AVUs/GenQuery2
            # ------------------------------------------------------------------
            print("\n[Stage 3] Workspace Editing via DavRODS + Metadata & GenQuery2", flush=True)
            pkg_rel = f"/{self.group}/pkg_{self.ts}"
            pkg_coll = f"{self.research_coll}/pkg_{self.ts}"
            r = self.dav_req("MKCOL", f"{pkg_rel}/", self.alice, self.args.user_password)
            self.check("MKCOL creates research package folder (201)", r.status_code == 201, f"(got {r.status_code})")

            # Upload 1 MiB binary payload + yoda-metadata.json
            payload = os.urandom(1024 * 1024)
            payload_sha = hashlib.sha256(payload).hexdigest()
            r = self.dav_req("PUT", f"{pkg_rel}/dataset.bin", self.alice, self.args.user_password, data=payload)
            self.check("PUT 1 MiB dataset.bin via DavRODS", r.status_code in (200, 201, 204), f"(got {r.status_code})")

            meta_doc = json.dumps({
                "Title": f"E2E Dataset {self.ts}",
                "Description": "Automated Yoda + DavRODS end-to-end verification package",
                "Creator": [{"Name": {"Given_Name": "Alice", "Family_Name": "Researcher"}}],
                "License": "Creative Commons Attribution 4.0 International Public License",
                "Data_Access_Restriction": "Open - freely retrievable",
            }).encode("utf-8")
            r = self.dav_req("PUT", f"{pkg_rel}/yoda-metadata.json", self.alice, self.args.user_password, data=meta_doc)
            self.check("PUT yoda-metadata.json via DavRODS", r.status_code in (200, 201, 204), f"(got {r.status_code})")

            # COPY -> MOVE -> DELETE scratch file via DavRODS
            r = self.dav_req("PUT", f"{pkg_rel}/scratch.txt", self.bob, self.args.user_password, data=b"scratch")
            self.check("Bob PUTs scratch.txt into package", r.status_code in (200, 201, 204), f"(got {r.status_code})")
            r = self.dav_req(
                "COPY", f"{pkg_rel}/scratch.txt", self.alice, self.args.user_password,
                headers={"Destination": f"{self.dest_base}{pkg_rel}/scratch_copy.txt", "Overwrite": "T"},
            )
            self.check("Alice COPYs scratch.txt via DavRODS", r.status_code in (201, 204), f"(got {r.status_code})")
            r = self.dav_req(
                "MOVE", f"{pkg_rel}/scratch_copy.txt", self.alice, self.args.user_password,
                headers={"Destination": f"{self.dest_base}{pkg_rel}/scratch_moved.txt", "Overwrite": "T"},
            )
            self.check("Alice MOVEs scratch_copy.txt via DavRODS", r.status_code in (201, 204), f"(got {r.status_code})")
            r = self.dav_req("DELETE", f"{pkg_rel}/scratch_moved.txt", self.alice, self.args.user_password)
            self.check("Alice DELETEs scratch_moved.txt via DavRODS", r.status_code in (200, 204), f"(got {r.status_code})")
            self.dav_req("DELETE", f"{pkg_rel}/scratch.txt", self.alice, self.args.user_password)

            # Metadata (imeta) + GenQuery2 (iquery)
            self.cli_run(["imeta", "add", "-d", f"{pkg_coll}/dataset.bin", "e2e_tag", f"run_{self.ts}", "v1"])
            iq_out = self.cli_run([
                "iquery",
                f"SELECT DATA_NAME, META_DATA_ATTR_VALUE WHERE COLL_NAME = '{pkg_coll}' AND META_DATA_ATTR_NAME = 'e2e_tag'",
            ]).stdout
            self.check("imeta + GenQuery2 iquery returns dataset.bin metadata", "dataset.bin" in iq_out and f"run_{self.ts}" in iq_out)

            # ------------------------------------------------------------------
            # STAGE 4: Yoda Folder Lock / Unlock & PEP Protection via DavRODS
            # ------------------------------------------------------------------
            print("\n[Stage 4] Yoda Folder Lock/Unlock & PEP Protection", flush=True)
            lock_resp = self.yoda_api(admin_prc, "api_folder_lock", {"coll": pkg_coll})
            self.check("api_folder_lock locks workspace", lock_resp.get("status") == "ok", f"(resp={lock_resp})")

            r = self.dav_req("PUT", f"{pkg_rel}/blocked_while_locked.txt", self.alice, self.args.user_password, data=b"nope")
            self.check("DavRODS PUT blocked while folder locked (Yoda PEP)", r.status_code in (403, 409, 500), f"(got {r.status_code})")

            r = self.dav_req("DELETE", f"{pkg_rel}/dataset.bin", self.alice, self.args.user_password)
            self.check("DavRODS DELETE blocked while folder locked (Yoda PEP)", r.status_code in (403, 409, 500), f"(got {r.status_code})")

            unlock_resp = self.yoda_api(admin_prc, "api_folder_unlock", {"coll": pkg_coll})
            self.check("api_folder_unlock unlocks workspace", unlock_resp.get("status") == "ok", f"(resp={unlock_resp})")

            r = self.dav_req("PUT", f"{pkg_rel}/post_unlock.txt", self.alice, self.args.user_password, data=b"allowed again")
            self.check("DavRODS PUT allowed again after unlock", r.status_code in (200, 201, 204), f"(got {r.status_code})")

            # ------------------------------------------------------------------
            # STAGE 5: Vault Promotion (Research -> Vault) & Vault Immutability
            # ------------------------------------------------------------------
            print("\n[Stage 5] Vault Promotion & Vault Immutability", flush=True)
            manifest = self.yoda_api(admin_prc, "api_research_manifest", {"coll": pkg_coll, "empty_colls": False})
            self.check("api_research_manifest enumerates package files", manifest.get("status") == "ok", f"(resp={str(manifest)[:160]})")

            # Promote package into vault (server-side copy + Yoda vault AVUs + read-only ACL)
            vault_pkg = f"{self.vault_coll}/pkg_{self.ts}[{self.ts}]"
            vault_rel = f"/{self.vault_group}/pkg_{self.ts}[{self.ts}]"
            self.cli_run(["imkdir", "-p", f"{vault_pkg}/original"])
            for fname in ["dataset.bin", "yoda-metadata.json", "post_unlock.txt"]:
                admin_prc.data_objects.copy(f"{pkg_coll}/{fname}", f"{vault_pkg}/original/{fname}")
            admin_prc.data_objects.copy(f"{pkg_coll}/yoda-metadata.json", f"{vault_pkg}/yoda-metadata[{self.ts}].json")
            self.cli_run(["imeta", "add", "-C", vault_pkg, "org_vault_status", "UNPUBLISHED", ""])
            self.cli_run(["imeta", "add", "-C", vault_pkg, "org_data_package_reference", f"e2e-ref-{self.ts}", ""])
            self.cli_run(["imeta", "add", "-C", vault_pkg, "org_action_log", json.dumps([str(self.ts), "secured", self.args.admin_user]), ""])
            self.cli_run(["ichmod", "-r", "read", self.group, vault_pkg])

            # Alice downloads dataset.bin from vault via DavRODS and verifies SHA-256
            r = self.dav_req("GET", f"{vault_rel}/original/dataset.bin", self.alice, self.args.user_password)
            got_sha = hashlib.sha256(r.content).hexdigest() if r.status_code == 200 else ""
            self.check("e2e_alice GETs vaulted dataset.bin via DavRODS (SHA-256 match)", r.status_code == 200 and got_sha == payload_sha, f"(status={r.status_code})")

            # Vault immutability: Alice cannot overwrite or delete vaulted files
            r = self.dav_req("PUT", f"{vault_rel}/original/tamper.txt", self.alice, self.args.user_password, data=b"tamper")
            self.check("Vault immutability blocks e2e_alice PUT", r.status_code in (403, 409, 500), f"(got {r.status_code})")
            r = self.dav_req("DELETE", f"{vault_rel}/original/dataset.bin", self.alice, self.args.user_password)
            self.check("Vault immutability blocks e2e_alice DELETE", r.status_code in (403, 409, 500), f"(got {r.status_code})")

            # Yoda Vault inspection APIs
            v_det = self.yoda_api(alice_prc, "api_vault_collection_details", {"path": vault_pkg})
            self.check("api_vault_collection_details succeeds on promoted vault pkg", v_det.get("status") == "ok", f"(err={str(v_det.get('debug_info') or v_det)[-300:]})")
            v_sys = self.yoda_api(alice_prc, "api_vault_system_metadata", {"coll": vault_pkg})
            self.check("api_vault_system_metadata succeeds on promoted vault pkg", v_sys.get("status") == "ok", f"(resp={str(v_sys)[:200]})")

            # ------------------------------------------------------------------
            # STAGE 6: Vault -> Research Copy, Tickets, Quotas, & Trash
            # ------------------------------------------------------------------
            print("\n[Stage 6] Vault -> Research Copy, Tickets, Quotas & Trash", flush=True)
            restored_coll = f"{self.research_coll}/restored_{self.ts}"
            restored_rel = f"/{self.group}/restored_{self.ts}"
            self.cli_run(["imkdir", "-p", restored_coll])
            admin_prc.data_objects.copy(f"{vault_pkg}/original/dataset.bin", f"{restored_coll}/dataset.bin")
            r = self.dav_req("GET", f"{restored_rel}/dataset.bin", self.bob, self.args.user_password)
            self.check("Vault -> Research copy-back verified via DavRODS (SHA-256 match)", r.status_code == 200 and hashlib.sha256(r.content).hexdigest() == payload_sha)

            # Ticket lifecycle
            t_out = self.cli_run(["iticket", "create", "read", f"{restored_coll}/dataset.bin"]).stdout
            tid = [l.split(":")[-1].strip() for l in t_out.splitlines() if "ticket:" in l.lower()][0]
            self.cli_run(["iticket", "delete", tid])
            self.check("iticket create & delete lifecycle succeeds", len(tid) > 0)

            # Logical quota lifecycle
            self.cli_run(["iquota", "set", restored_coll, "50", "52428800"])
            q_out = self.cli_run(["iquota"]).stdout
            self.cli_run(["iquota", "rm", restored_coll])
            self.check("iquota set/ls/rm lifecycle succeeds", restored_coll in q_out)

            # Soft-delete to trash + irmtrash
            self.cli_run(["irm", f"{restored_coll}/dataset.bin"])
            self.cli_run(["irmtrash"])
            r = self.dav_req("GET", f"{restored_rel}/dataset.bin", self.alice, self.args.user_password)
            self.check("irm (soft-delete) + irmtrash purges object (404)", r.status_code == 404, f"(got {r.status_code})")

            # ------------------------------------------------------------------
            # STAGE 7: Structured Audit Verification
            # ------------------------------------------------------------------
            print("\n[Stage 7] Structured Audit Verification", flush=True)
            time.sleep(0.25)  # allow 100ms micro-batch flush
            req = urllib.request.Request(f"{self.ctrl_url}/v1/audit/stats", headers={"Authorization": f"Bearer {self.admin_token}"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                stats = json.loads(resp.read().decode())
            self.check(
                f"GET /v1/audit/stats healthy (written={stats.get('written_total')}, dropped={stats.get('dropped_total')}, errs={stats.get('sink_errors_total')})",
                stats.get("dropped_total") == 0 and stats.get("sink_errors_total") == 0,
                f"(stats={stats})",
            )

            if self.args.audit_file and os.path.exists(self.args.audit_file):
                with open(self.args.audit_file) as af:
                    events = [json.loads(line) for line in af if line.strip()]
                protocols = {e["access"]["protocol"] for e in events}
                actors = {e["actor"]["username"] for e in events}
                raw_text = "\n".join(json.dumps(e) for e in events)
                self.check(
                    f"Audit JSONL captured multi-protocol events ({sorted(protocols)})",
                    "http_rest" in protocols and ({"irods_native", "irods_xml"} & protocols),
                    f"(protocols={protocols})",
                )
                self.check(
                    f"Audit JSONL attributed multiple actors (rods, alice, bob)",
                    {self.args.admin_user, self.alice, self.bob}.issubset(actors),
                    f"(actors={actors})",
                )
                self.check(
                    "Audit JSONL leaks zero user passwords",
                    self.args.user_password not in raw_text,
                )

        finally:
            # ------------------------------------------------------------------
            # CLEANUP (Idempotent)
            # ------------------------------------------------------------------
            print("\n[Cleanup] Removing E2E test collections, groups & users...", flush=True)
            if alice_prc:
                try:
                    alice_prc.cleanup()
                except Exception:
                    pass
            try:
                # Unlock in case a test failed while locked
                try:
                    self.yoda_api(admin_prc, "api_folder_unlock", {"coll": f"{self.research_coll}/pkg_{self.ts}"})
                except Exception:
                    pass
                for c in [self.research_coll, self.vault_coll]:
                    try:
                        admin_prc.collections.remove(c, recurse=True, force=True)
                    except Exception:
                        pass
                admin_prc.cleanup()
            except Exception:
                pass
            for cmd in [
                ["iadmin", "rmgroup", self.group],
                ["iadmin", "rmgroup", self.vault_group],
                ["iadmin", "rmuser", self.alice],
                ["iadmin", "rmuser", self.bob],
            ]:
                try:
                    self.cli_run(cmd, check_rc=False)
                except Exception:
                    pass

        print(f"\n=== E2E Result: {self.passed} passed, {self.failed} failed ===", flush=True)
        return 0 if self.failed == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Full Yoda + DavRODS + iCommands E2E suite for irods-ng")
    ap.add_argument("--ctrl-url", default="http://127.0.0.1:18088")
    ap.add_argument("--dav-url", default="https://127.0.0.1:8446")
    ap.add_argument("--dav-host", default="data.yoda")
    ap.add_argument("--irods-host", default="127.0.0.1")
    ap.add_argument("--irods-port", type=int, default=18247)
    ap.add_argument("--zone", default="tempZone")
    ap.add_argument("--admin-user", default="rods")
    ap.add_argument("--admin-password", default="test")
    ap.add_argument("--user-password", default="E2ePass_99!")
    ap.add_argument("--rods-cli", default="/home/antigravity/rods-ng/target/release/rods-cli")
    ap.add_argument("--audit-file", default="/tmp/yoda-runtime/logs/audit.jsonl")
    args = ap.parse_args()
    return E2ERunner(args).run()


if __name__ == "__main__":
    sys.exit(main())
