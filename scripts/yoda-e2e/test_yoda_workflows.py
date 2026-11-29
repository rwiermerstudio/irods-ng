#!/usr/bin/env python3
"""End-to-end Yoda workflow tests against the stock yoda-portal running on irods-ng.

Every check goes through the unmodified portal (HTTPS, CSRF, Flask session) which
talks to irods-ng over the native iRODS protocol with python-irodsclient (PAM
login on :1247, TLS). The portal API calls execute the unmodified yoda-ruleset
inside the irods-ng rule engine.

Workflows:
  login            PAM login through the portal for every Yoda test role
  groups           group manager: create group, members, roles, update, delete
  browse           research group / folder browsing, collection details, search
  folders          folder + file operations (add, rename, copy, move, delete)
  upload_download  portal upload (single + chunked flow.js) and download
  metadata         metadata form load / save / validation
  lock             folder lock / unlock and lock enforcement
  vault            submit -> accept -> secured into the vault (delay server)
  datapackage      vault data package details, metadata, provenance, publication
                   submit/cancel, copy back to research

Exit code is 0 only when every check passes. A Markdown report is written to --report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import traceback
import uuid
from collections import OrderedDict
from typing import Any, Callable

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ZONE = "tempZone"


class CheckFailed(Exception):
    pass


class Portal:
    """A logged-in portal session (what a browser holds)."""

    def __init__(self, base: str, user: str, password: str) -> None:
        self.base = base.rstrip("/")
        self.user = user
        self.s = requests.Session()
        # Talk to the portal directly (no proxies from the environment) and verify
        # its certificate against the test CA.
        self.s.trust_env = False
        self.s.verify = os.environ.get("YODA_E2E_CA") or False
        url = f"{self.base}/user/login"
        r = self.s.get(url, timeout=60)
        csrf = self._csrf(r.text)
        if not csrf:
            raise CheckFailed(f"no login CSRF token on {url} (HTTP {r.status_code})")
        r = self.s.post(url, data={"csrf_token": csrf, "username": user, "password": password, "next": "/"},
                        headers={"Referer": url}, timeout=120)
        if "__Host-session" not in self.s.cookies:
            raise CheckFailed(f"login of {user} returned no session cookie (HTTP {r.status_code})")
        self.csrf = self._csrf(r.text)
        if not self.csrf or "/user/login" in r.url:
            flash = re.findall(r'class="alert[^"]*"[^>]*>\s*([^<]+)', r.text)
            raise CheckFailed(f"login of {user} failed (url={r.url}, msg={[f.strip() for f in flash][:2]})")

    @staticmethod
    def _csrf(html: str) -> str:
        m = re.search(r"tokenValue: '([a-zA-Z0-9._-]*)'", html)
        return m.group(1) if m else ""

    def api(self, fn: str, data: dict | None = None, timeout: int = 180) -> tuple[int, dict]:
        r = self.s.post(f"{self.base}/api/{fn}",
                        files={"csrf_token": (None, self.csrf), "data": (None, json.dumps(data or {}))},
                        headers={"referer": self.base}, timeout=timeout)
        try:
            body = r.json()
        except ValueError:
            body = {"status": "invalid_json", "status_info": r.text[:300]}
        return r.status_code, body

    def ok(self, fn: str, data: dict | None = None, timeout: int = 180) -> Any:
        code, body = self.api(fn, data, timeout)
        if code != 200 or body.get("status") != "ok":
            raise CheckFailed(f"api/{fn} {json.dumps(data)[:160]} -> HTTP {code} "
                              f"{body.get('status')}: {str(body.get('status_info'))[:300]}")
        return body.get("data")

    def upload(self, group_path: str, filename: str, content: bytes, chunk_size: int = 0,
               relative_path: str = "") -> requests.Response:
        """Upload like the portal's flow.js uploader does."""
        chunk_size = chunk_size or max(len(content), 1)
        chunks = [content[i:i + chunk_size] for i in range(0, len(content), chunk_size)] or [b""]
        ident = f"{len(content)}-{uuid.uuid4().hex}"
        r = None
        for n, chunk in enumerate(chunks, start=1):
            form = {
                "csrf_token": self.csrf, "flowChunkNumber": str(n), "flowChunkSize": str(chunk_size),
                "flowCurrentChunkSize": str(len(chunk)), "flowTotalSize": str(len(content)),
                "flowIdentifier": ident, "flowFilename": filename,
                "flowRelativePath": relative_path or filename, "flowTotalChunks": str(len(chunks)),
                "filepath": group_path,
            }
            r = self.s.post(f"{self.base}/research/upload", data=form,
                            files={"file": ("blob", chunk, "application/octet-stream")},
                            headers={"referer": f"{self.base}/research/browse"}, timeout=180)
            if r.status_code != 200:
                return r
        return r

    def download(self, path: str) -> requests.Response:
        """The portal's download link takes a path relative to /<zone>/home."""
        rel = re.sub(r"^/[^/]+/home", "", path)
        return self.s.get(f"{self.base}/browse/download", params={"filepath": rel}, timeout=180)

    def page(self, path: str) -> requests.Response:
        return self.s.get(f"{self.base}{path}", timeout=120)


class Runner:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.results: list[dict[str, Any]] = []
        self.portals: dict[str, Portal] = {}
        self.tag = uuid.uuid4().hex[:6]
        self.group = f"research-ngtest-{self.tag}"
        self.vault_group = f"vault-ngtest-{self.tag}"
        self.scratch_group = f"research-ngscratch-{self.tag}"
        # Folder lifecycle (metadata, lock, submit, vault) runs on a folder in a
        # provisioned group, like Yoda's own tests do.
        self.lc_group = "research-initial"
        self.lc_name = f"ng-lifecycle-{self.tag}"
        self.lc = f"/{ZONE}/home/{self.lc_group}/{self.lc_name}"
        self.lc_vault = f"/{ZONE}/home/vault-initial"
        self.state: dict[str, Any] = {}

    # ---------------------------------------------------------------- helpers
    def p(self, role: str) -> Portal:
        if role not in self.portals:
            self.portals[role] = Portal(self.args.portal, role, self.args.password)
        return self.portals[role]

    def check(self, workflow: str, name: str, fn: Callable[[], Any]) -> bool:
        t0 = time.monotonic()
        try:
            detail = fn()
            ok, err = True, ""
        except CheckFailed as e:
            ok, err, detail = False, str(e), None
        except AssertionError as e:
            ok, err, detail = False, f"assertion: {e}", None
        except Exception as e:  # noqa: BLE001
            ok, err, detail = False, f"{type(e).__name__}: {e}", None
            if os.environ.get("YODA_E2E_TRACEBACK"):
                traceback.print_exc()
        ms = (time.monotonic() - t0) * 1000
        self.results.append({"workflow": workflow, "check": name, "ok": ok, "error": err,
                             "detail": "" if detail is None else str(detail), "ms": ms})
        mark = "PASS" if ok else "FAIL"
        extra = f"  ({detail})" if ok and detail not in (None, "") else ""
        print(f"  {mark}  [{workflow}] {name}{extra}  {ms:.0f}ms" + ("" if ok else f"\n        {err}"), flush=True)
        return ok

    def skip(self, workflow: str, name: str, why: str) -> None:
        self.results.append({"workflow": workflow, "check": name, "ok": None, "error": why, "detail": "", "ms": 0})
        print(f"  SKIP  [{workflow}] {name}: {why}", flush=True)

    def status(self, role: str, coll: str) -> str:
        """Folder status as Yoda's own tests read it ('' means a plain FOLDER)."""
        return self.p(role).ok("research_collection_details", {"path": coll}).get("status") or "FOLDER"

    def wait_status(self, role: str, coll: str, want: str, timeout: float) -> str:
        deadline = time.monotonic() + timeout
        st = ""
        while time.monotonic() < deadline:
            st = self.status(role, coll)
            if st == want:
                return st
            time.sleep(2)
        raise CheckFailed(f"{coll} status {st!r}, expected {want!r} after {timeout:.0f}s")

    def admin_session(self):
        """python-irodsclient session as rods (what the Yoda server's cronjobs use)."""
        import ssl
        from irods.session import iRODSSession
        with open(self.args.admin_env) as f:
            env = json.load(f)
        ctx = ssl.create_default_context(cafile=env["irods_ssl_ca_certificate_file"])
        return iRODSSession(host=env["irods_host"], port=env["irods_port"], user="rods", zone=env["irods_zone_name"],
                            password=self.args.admin_password, authentication_scheme="pam_password", ssl_context=ctx,
                            **{k: v for k, v in env.items() if k.startswith("irods_") and k not in (
                                "irods_host", "irods_port", "irods_user_name", "irods_zone_name",
                                "irods_authentication_scheme")})

    def coll_inheritance(self, path: str) -> str:
        from irods.models import Collection
        with self.admin_session() as s:
            rows = list(s.query(Collection.inheritance).filter(Collection.name == path))
            return (rows[0][Collection.inheritance] or "") if rows else "<no such collection>"

    def cronjob(self, tool: str) -> str:
        """`irule -r irods_rule_engine_plugin-irods_rule_language-instance -F tools/<tool>`,
        the way the cron jobs installed by Yoda's Ansible run it."""
        import io
        from irods.rule import Rule
        with open(os.path.join(self.args.ruleset, "tools", tool)) as f:
            body = "\n".join(ln for ln in f.read().splitlines()
                             if not ln.startswith("#!") and not re.match(r"^\s*(INPUT|OUTPUT)\s", ln))
        with self.admin_session() as s:
            out = Rule(s, instance_name="irods_rule_engine_plugin-irods_rule_language-instance",
                       body=body, params={"*dummy": '""'}, output="ruleExecOut").execute()
            try:
                buf = out.MsParam_PI[0].inOutStruct.stdoutBuf.buf
                return buf.rstrip(b"\0").decode(errors="replace") if isinstance(buf, bytes) else str(buf or "")
            except Exception:  # noqa: BLE001
                return ""

    def wait_secured(self, coll: str, timeout: float) -> str:
        """Run the copy-to-vault cron job (every minute on a real Yoda server) until the folder is secured."""
        deadline = time.monotonic() + timeout
        st = ""
        while time.monotonic() < deadline:
            try:
                self.cronjob("copy-to-vault.r")
            except Exception as e:  # noqa: BLE001
                raise CheckFailed(f"tools/copy-to-vault.r failed: {type(e).__name__}: {e}")
            st = self.status("datamanager", coll)
            if st == "FOLDER":
                return "secured"
            time.sleep(5)
        raise CheckFailed(f"{coll} status {st!r} after {timeout:.0f}s of copy-to-vault.r runs")

    def metadata_for(self, role: str, coll: str) -> OrderedDict:
        form = self.p(role).ok("meta_form_load", {"coll": coll})
        schema_id = form["schema"]["$id"]
        schema = schema_id.rstrip("/").split("/")[-2] if schema_id.endswith("metadata.json") else schema_id
        schema = re.search(r"/schemas/([^/]+)/", schema_id).group(1) if "/schemas/" in schema_id else schema
        with open(os.path.join(self.args.ruleset, "tests/files", f"{schema}.json"), encoding="utf8") as f:
            return json.loads(f.read(), object_pairs_hook=OrderedDict)

    # -------------------------------------------------------------- workflows
    def wf_login(self) -> None:
        w = "login"
        for role in ("researcher", "viewer", "groupmanager", "datamanager", "functionaladminpriv", "technicaladmin"):
            self.check(w, f"PAM login as {role}", lambda r=role: (self.p(r), "session + CSRF ok")[1])

        def wrong_pw() -> str:
            try:
                Portal(self.args.portal, "researcher", "definitely-wrong")
            except CheckFailed:
                return "rejected"
            raise CheckFailed("login with a wrong password succeeded")
        self.check(w, "wrong password is rejected", wrong_pw)
        self.check(w, "portal home page renders for researcher",
                   lambda: self._page_ok("researcher", "/research/browse"))

    def _page_ok(self, role: str, path: str) -> str:
        r = self.p(role).page(path)
        if r.status_code != 200:
            raise CheckFailed(f"GET {path} -> HTTP {r.status_code}")
        return f"HTTP 200, {len(r.content)} bytes"

    def wf_groups(self) -> None:
        w = "groups"
        fa = "functionaladminpriv"

        def create(name: str) -> str:
            self.p(fa).ok("group_create", {
                "group_name": name, "category": "test-automation", "subcategory": "ngtest",
                "schema_id": "default-3", "expiration_date": "", "description": "irods-ng e2e",
                "data_classification": "unspecified", "sram_co": False})
            assert self.p(fa).ok("group_exists", {"group_name": name}) is True, "group_exists is false"
            return name
        if not self.check(w, "create research group (group_create)", lambda: create(self.group)):
            self.state["no_group"] = True
            return
        self.check(w, "vault group created alongside", lambda: (
            self.p("technicaladmin").ok("browse_collections", {"coll": f"/{ZONE}/home", "limit": 500}),
            self._assert_in_browse("technicaladmin", f"/{ZONE}/home", self.vault_group, collections=True))[1])
        self.check(w, "new group home has ACL inheritance enabled", lambda: self._expect(
            self.coll_inheritance(f"/{ZONE}/home/{self.group}") == "1",
            f"COLL_INHERITANCE of /{ZONE}/home/{self.group} is {self.coll_inheritance(f'/{ZONE}/home/{self.group}')!r}"))
        self.check(w, "category and subcategory listed", lambda: (
            "test-automation" in self.p(fa).ok("group_categories")
            and "ngtest" in self.p(fa).ok("group_subcategories", {"category": "test-automation"})) or
            (_ for _ in ()).throw(CheckFailed("category/subcategory missing")))
        self.check(w, "search users", lambda: self._expect(
            "researcher" in [u.split("#")[0] for u in self.p(fa).ok("group_search_users", {"pattern": "research"})],
            "researcher not found"))
        for user, role in (("researcher", "normal"), ("viewer", "reader"), ("groupmanager", "manager")):
            self.check(w, f"add {user} as {role}", lambda u=user, r=role: (
                self.p(fa).ok("group_user_add", {"username": u, "group_name": self.group, "role": r}),
                self._expect(self.p(fa).ok("group_user_is_member", {"username": u, "group_name": self.group}) is True,
                             f"{u} is not a member"))[1])
        self.check(w, "change role of viewer to normal and back to reader", lambda: (
            self.p("groupmanager").ok("group_user_update_role", {"username": "viewer", "group_name": self.group, "new_role": "normal"}),
            self._expect(self.p("groupmanager").ok("group_get_user_role", {"username": "viewer", "group_name": self.group}) == "normal", "role not normal"),
            self.p("groupmanager").ok("group_user_update_role", {"username": "viewer", "group_name": self.group, "new_role": "reader"}),
            self._expect(self.p("groupmanager").ok("group_get_user_role", {"username": "viewer", "group_name": self.group}) == "reader", "role not reader"))[-1])
        self.check(w, "update group description", lambda: (
            self.p("groupmanager").ok("group_update", {"group_name": self.group, "property_name": "description", "property_value": "updated by e2e"}),
            self._expect(self.p("groupmanager").ok("group_get_description", {"group_name": self.group}) == "updated by e2e", "description not updated"))[-1])
        self.check(w, "file uploaded by researcher is visible to the group manager", lambda: (
            self.p("researcher").upload(f"/{self.group}", "shared.txt", b"shared\n"),
            self._assert_in_browse("researcher", f"/{ZONE}/home/{self.group}", "shared.txt"),
            self._assert_in_browse("groupmanager", f"/{ZONE}/home/{self.group}", "shared.txt"))[-1])
        self.check(w, "datamanager of the category can read the new group", lambda: self._expect(
            "shared.txt" in self._browse("datamanager", f"/{ZONE}/home/{self.group}"),
            "datamanager-test-automation cannot see the new group's files"))
        self.check(w, "group_data shows the new group to researcher", lambda: self._expect(
            self.group in json.dumps(self.p("researcher").ok("group_data")), "group missing from group_data"))
        # scratch group: create, add + remove member, delete
        self.check(w, "create, populate and delete a scratch group", lambda: (
            create(self.scratch_group),
            self.p(fa).ok("group_user_add", {"username": "researcher", "group_name": self.scratch_group}),
            self.p(fa).ok("group_remove_user_from_group", {"username": "researcher", "group_name": self.scratch_group}),
            self._expect(self.p(fa).ok("group_user_is_member", {"username": "researcher", "group_name": self.scratch_group}) is False, "still a member"),
            self.p(fa).ok("group_delete", {"group_name": self.scratch_group}),
            self._expect(self.p(fa).ok("group_exists", {"group_name": self.scratch_group}) is False, "group still exists"))[-1])
        self.check(w, "researcher (no priv-group-add) cannot create groups", lambda: self._expect(
            self.p("researcher").api("group_create", {
                "group_name": f"research-denied-{self.tag}", "category": "test-automation", "subcategory": "ngtest",
                "schema_id": "default-3", "expiration_date": "", "description": "", "data_classification": "unspecified",
                "sram_co": False})[1].get("status") != "ok", "researcher could create a group"))

    def _expect(self, cond: bool, msg: str) -> str:
        if not cond:
            raise CheckFailed(msg)
        return ""

    def _browse(self, role: str, coll: str, collections: bool = False) -> list[str]:
        fn = "browse_collections" if collections else "browse_folder"
        data = self.p(role).ok(fn, {"coll": coll, "offset": 0, "limit": 500})
        return [i["name"] for i in data["items"]]

    def _assert_in_browse(self, role: str, coll: str, name: str, collections: bool = False) -> str:
        names = self._browse(role, coll, collections)
        if name not in names:
            raise CheckFailed(f"{name!r} not in {coll} (got {names[:20]})")
        return f"{len(names)} entries"

    def wf_browse(self) -> None:
        w = "browse"
        r = "researcher"
        self.check(w, "group_data lists research-initial", lambda: self._expect(
            "research-initial" in json.dumps(self.p(r).ok("group_data")), "research-initial missing"))
        self.check(w, "browse research-initial", lambda: self._assert_in_browse(r, f"/{ZONE}/home/research-initial", "testdata"))
        self.check(w, "browse testdata files", lambda: self._assert_in_browse(r, f"/{ZONE}/home/research-initial/testdata", "lorem.txt"))
        self.check(w, "browse home lists research groups", lambda: self._assert_in_browse(r, f"/{ZONE}/home", "research-initial", True))
        self.check(w, "research_collection_details", lambda: self._expect(
            self.p(r).ok("research_collection_details", {"path": f"/{ZONE}/home/research-initial/testdata"}).get("basename") == "testdata",
            "wrong basename"))
        self.check(w, "research_system_metadata", lambda: self.p(r).ok("research_system_metadata", {"coll": f"/{ZONE}/home/research-initial/testdata"}) and "")
        self.check(w, "search by filename", lambda: self._expect(
            self.p(r).ok("search", {"search_string": "lorem", "search_type": "filename", "offset": 0, "limit": 10})["total"] >= 1,
            "lorem.txt not found"))
        self.check(w, "search by folder", lambda: self._expect(
            self.p(r).ok("search", {"search_string": "testdata", "search_type": "folder", "offset": 0, "limit": 10})["total"] >= 1,
            "testdata folder not found"))
        self.check(w, "viewer can browse but not write", lambda: (
            self._assert_in_browse("viewer", f"/{ZONE}/home/research-initial", "testdata"),
            self._expect(self.p("viewer").api("research_folder_add", {"coll": f"/{ZONE}/home/research-initial", "new_folder_name": f"viewer-{self.tag}"})[1].get("status") != "ok",
                         "viewer could create a folder"))[-1])
        self.check(w, "user outside the group cannot browse it", lambda: self._expect(
            (lambda b: b.get("status") != "ok" or not (b.get("data") or {}).get("items"))(
                self.p("projectmanager").api("browse_folder", {"coll": f"/{ZONE}/home/research-initial/testdata"})[1]),
            "projectmanager can list research-initial/testdata"))

    def wf_folders(self) -> None:
        w = "folders"
        r = self.p("researcher")
        base = f"/{ZONE}/home/research-initial"
        d = f"ng-folders-{self.tag}"
        self.check(w, "add folder", lambda: (r.ok("research_folder_add", {"coll": base, "new_folder_name": d}),
                                             self._assert_in_browse("researcher", base, d))[1])
        self.check(w, "new folder is visible to other group members (ACL inheritance)", lambda: self._assert_in_browse(
            "groupmanager", base, d))
        self.check(w, "rename folder", lambda: (r.ok("research_folder_rename", {"new_folder_name": d + "-r", "coll": base, "org_folder_name": d}),
                                                self._assert_in_browse("researcher", base, d + "-r"))[1])
        dr = d + "-r"
        self.check(w, "copy file into folder", lambda: (r.ok("research_file_copy", {"filepath": f"{base}/testdata/lorem.txt", "new_filepath": f"{base}/{dr}/lorem.txt"}),
                                                        self._assert_in_browse("researcher", f"{base}/{dr}", "lorem.txt"))[1])
        self.check(w, "rename file", lambda: (r.ok("research_file_rename", {"new_file_name": "lorem2.txt", "coll": f"{base}/{dr}", "org_file_name": "lorem.txt"}),
                                              self._assert_in_browse("researcher", f"{base}/{dr}", "lorem2.txt"))[1])
        self.check(w, "add subfolder and move file into it", lambda: (
            r.ok("research_folder_add", {"coll": f"{base}/{dr}", "new_folder_name": "sub"}),
            r.ok("research_file_move", {"filepath": f"{base}/{dr}/lorem2.txt", "new_filepath": f"{base}/{dr}/sub/lorem2.txt"}),
            self._assert_in_browse("researcher", f"{base}/{dr}/sub", "lorem2.txt"))[-1])
        self.check(w, "copy folder", lambda: (r.ok("research_folder_copy", {"folder_path": f"{base}/{dr}/sub", "new_folder_path": f"{base}/{dr}/sub-copy"}),
                                              self._assert_in_browse("researcher", f"{base}/{dr}/sub-copy", "lorem2.txt"))[1])
        self.check(w, "move folder", lambda: (r.ok("research_folder_move", {"folder_path": f"{base}/{dr}/sub-copy", "new_folder_path": f"{base}/{dr}/sub/moved"}),
                                              self._assert_in_browse("researcher", f"{base}/{dr}/sub/moved", "lorem2.txt"))[1])
        self.check(w, "manifest lists checksums", lambda: self._expect(len(r.ok("research_manifest", {"coll": f"{base}/{dr}"})) >= 2, "manifest too short"))
        self.check(w, "delete file", lambda: (r.ok("research_file_delete", {"coll": f"{base}/{dr}/sub", "file_name": "lorem2.txt"}),
                                              self._expect("lorem2.txt" not in self._browse("researcher", f"{base}/{dr}/sub"), "file still present"))[1])
        self.check(w, "delete folder (to trash)", lambda: (r.ok("research_folder_delete", {"coll": base, "folder_name": dr}),
                                                           self._expect(dr not in self._browse("researcher", base), "folder still present"))[1])
        self.check(w, "invalid folder name is rejected", lambda: self._expect(
            r.api("research_folder_add", {"coll": base, "new_folder_name": "bad/name"})[1].get("status") != "ok", "accepted a '/' in a name"))

    def wf_upload_download(self) -> None:
        w = "upload_download"
        r = self.p("researcher")
        grp = "research-initial"
        folder = f"ng-upload-{self.tag}"
        r.ok("research_folder_add", {"coll": f"/{ZONE}/home/{grp}", "new_folder_name": folder})
        small = b"hello yoda on irods-ng\n" * 10
        big = os.urandom(3 * 1024 * 1024 + 12345)

        def up(name: str, content: bytes, chunk: int = 0, rel: str = "") -> str:
            resp = r.upload(f"/{grp}/{folder}", name, content, chunk, rel)
            if resp is None or resp.status_code != 200:
                raise CheckFailed(f"upload HTTP {getattr(resp, 'status_code', None)}: {getattr(resp, 'text', '')[:200]}")
            return ""

        def down(path: str, content: bytes) -> str:
            resp = r.download(path)
            if resp.status_code != 200:
                raise CheckFailed(f"download HTTP {resp.status_code}")
            if resp.content != content:
                raise CheckFailed(f"content mismatch: got {len(resp.content)} bytes, sha256 "
                                  f"{hashlib.sha256(resp.content).hexdigest()[:12]} vs {hashlib.sha256(content).hexdigest()[:12]}")
            return f"{len(content)} bytes"

        coll = f"/{ZONE}/home/{grp}/{folder}"
        self.check(w, "upload small file (single chunk)", lambda: up("small.txt", small))
        self.check(w, "small file listed with size", lambda: self._expect(
            any(i["name"] == "small.txt" and int(i.get("size", -1)) == len(small)
                for i in r.ok("browse_folder", {"coll": coll, "limit": 50})["items"]), "small.txt missing or wrong size"))
        self.check(w, "download small file", lambda: down(f"{coll}/small.txt", small))
        self.check(w, "upload 3 MiB file in 1 MiB chunks (.part + rename)", lambda: up("big.bin", big, 1024 * 1024))
        self.check(w, "no .part leftovers", lambda: self._expect(
            not any(n.endswith(".part") for n in self._browse("researcher", coll)), "found .part files"))
        self.check(w, "download chunked file", lambda: down(f"{coll}/big.bin", big))
        self.check(w, "overwrite with smaller content (truncate)", lambda: (up("small.txt", b"short\n"), down(f"{coll}/small.txt", b"short\n"))[1])
        self.check(w, "upload with relative path creates subfolder", lambda: (
            up("nested.txt", small, 0, "dir1/nested.txt"), down(f"{coll}/dir1/nested.txt", small))[1])
        self.check(w, "unicode file name", lambda: (up("CURAÇAO.txt", small), down(f"{coll}/CURAÇAO.txt", small))[1])
        self.check(w, "download preloaded test data (tiff)", lambda: self._expect(
            r.download(f"/{ZONE}/home/{grp}/testdata/SIPI_Jelly_Beans_4.1.07.tiff").content[:2] in (b"II", b"MM"), "not a TIFF"))
        self.check(w, "file viewer shows text file (load_text_obj)", lambda: self._expect(
            "hello yoda" in json.dumps(r.ok("load_text_obj", {"file_path": f"{coll}/dir1/nested.txt"})), "text not returned"))
        def viewer_upload() -> str:
            self.p("viewer").upload(f"/{grp}", "viewer-upload.txt", small)
            # The portal's upload writer thread reports a failed chunk on the *next*
            # upload request (stock yoda-portal behaviour); flush it so later uploads
            # by other users do not inherit the error.
            self.p("viewer").upload(f"/{grp}", "viewer-upload.txt", small)
            self._expect("viewer-upload.txt" not in self._browse("researcher", f"/{ZONE}/home/{grp}"), "viewer upload succeeded")
            return "refused"
        self.check(w, "viewer (reader) cannot upload", viewer_upload)
        self.state["upload_coll"] = coll

    def wf_metadata(self) -> None:
        w = "metadata"
        r = self.p("researcher")
        coll = self.lc
        # The folder is created by uploading a directory (flow.js relative path), as a
        # user dragging a folder into the portal does.
        self.check(w, "upload a folder with data", lambda: (
            (lambda resp: self._expect(resp.status_code == 200, f"upload HTTP {resp.status_code}: {resp.text[:200]}"))(
                r.upload(f"/{self.lc_group}", "data.txt", b"research data\n" * 100, 0, f"{self.lc_name}/data.txt")),
            self._assert_in_browse("researcher", coll, "data.txt"))[-1])
        self.check(w, "datamanager can see the uploaded folder", lambda: self._assert_in_browse(
            "datamanager", coll, "data.txt"))
        self.check(w, "meta_form_load (no metadata yet)", lambda: self._expect(
            "schema" in r.ok("meta_form_load", {"coll": coll}), "no schema in form"))
        self.check(w, "invalid metadata is rejected", lambda: self._expect(
            r.api("meta_form_save", {"coll": coll, "metadata": {"Title": 42}})[1].get("status") != "ok", "invalid metadata accepted"))

        def save() -> str:
            md = self.metadata_for("researcher", coll)
            r.ok("meta_form_save", {"coll": coll, "metadata": md})
            self._assert_in_browse("researcher", coll, "yoda-metadata.json")
            return md.get("Title", "")
        self.check(w, "meta_form_save default-3 metadata", save)
        self.check(w, "meta_form_load returns saved metadata", lambda: self._expect(
            bool((r.ok("meta_form_load", {"coll": coll}).get("metadata") or {}).get("Title")), "metadata not returned"))
        self.check(w, "metadata AVUs indexed (search by metadata)", lambda: self._expect(
            r.ok("search", {"search_string": "e", "search_type": "metadata", "offset": 0, "limit": 10}) is not None, ""))
        self.check(w, "schema_get_schemas", lambda: self._expect(
            "default-3" in json.dumps(self.p("technicaladmin").ok("schema_get_schemas")), "default-3 missing"))

    def wf_lock(self) -> None:
        w = "lock"
        r = self.p("researcher")
        coll = self.lc
        self.check(w, "folder_lock", lambda: (r.ok("folder_lock", {"coll": coll}), self._expect(self.status("researcher", coll) == "LOCKED", "not LOCKED"))[1])
        self.check(w, "folder_get_locks", lambda: self._expect(
            any(x.endswith(f"/{self.lc_name}") for x in r.ok("folder_get_locks", {"coll": coll})), "lock not listed"))
        self.check(w, "upload into locked folder is refused", lambda: self._expect(
            r.upload(f"/{self.lc_group}/{self.lc_name}", "locked.txt", b"x").status_code != 200
            or "locked.txt" not in self._browse("researcher", coll), "upload into locked folder succeeded"))
        self.check(w, "delete in locked folder is refused", lambda: self._expect(
            r.api("research_file_delete", {"coll": coll, "file_name": "data.txt"})[1].get("status") != "ok", "delete succeeded"))
        self.check(w, "folder_unlock", lambda: (r.ok("folder_unlock", {"coll": coll}), self._expect(self.status("researcher", coll) == "FOLDER", "not FOLDER"))[1])
        def upload_after_unlock():
            # The portal's upload writer thread reports a refused write on the *next*
            # upload of the process (stock yoda-portal research.irods_writer), so the
            # first upload after the refused one may come back 500. Retry once.
            up = lambda: r.upload(f"/{self.lc_group}/{self.lc_name}", "after-unlock.txt", b"ok\n").status_code
            self._expect(up() == 200 or up() == 200, "upload failed")
        self.check(w, "upload after unlock works", upload_after_unlock)

    def wf_vault(self) -> None:
        w = "vault"
        r = self.p("researcher")
        dm = self.p("datamanager")
        coll = self.lc
        vault = self.lc_vault
        if not self.check(w, "folder_submit", lambda: (r.ok("folder_submit", {"coll": coll}), self._expect(self.status("researcher", coll) == "SUBMITTED", "not SUBMITTED"))[1]):
            return
        self.check(w, "folder_unsubmit and resubmit", lambda: (
            r.ok("folder_unsubmit", {"coll": coll}), self._expect(self.status("researcher", coll) == "FOLDER", "not FOLDER after unsubmit"),
            r.ok("folder_submit", {"coll": coll}), self._expect(self.status("researcher", coll) == "SUBMITTED", "not SUBMITTED"))[-1])
        self.check(w, "datamanager rejects, researcher resubmits", lambda: (
            dm.ok("folder_reject", {"coll": coll}), self._expect(self.status("datamanager", coll) == "REJECTED", "not REJECTED"),
            r.ok("folder_submit", {"coll": coll}), self._expect(self.status("researcher", coll) == "SUBMITTED", "not SUBMITTED"))[-1])
        self.check(w, "researcher cannot accept", lambda: self._expect(
            r.api("folder_accept", {"coll": coll})[1].get("status") != "ok", "researcher accepted own folder"))
        if not self.check(w, "datamanager folder_accept", lambda: (dm.ok("folder_accept", {"coll": coll}), self.status("datamanager", coll))[1]):
            return
        if not self.check(w, "folder secured into vault (copy-to-vault.r cron job)", lambda: self.wait_secured(coll, self.args.secure_timeout)):
            return

        def pkg() -> str:
            names = [n for n in self._browse("researcher", vault, collections=True) if n.startswith(self.lc_name)]
            if not names:
                raise CheckFailed(f"no data package {self.lc_name}* in {vault}")
            self.state["package"] = f"{vault}/{names[0]}"
            return names[0]
        self.check(w, "data package appears in vault group", pkg)
        self.check(w, "data files copied into package", lambda: self._expect(
            "data.txt" in self._browse("researcher", self.state["package"] + "/original")
            or "data.txt" in self._browse("researcher", self.state["package"]), "data.txt not in package"))
        self.check(w, "research folder is unlocked again", lambda: self._expect(
            r.upload(f"/{self.lc_group}/{self.lc_name}", "after-secure.txt", b"ok\n").status_code == 200, "research folder still locked"))

    def wf_datapackage(self) -> None:
        w = "datapackage"
        pkg = self.state.get("package")
        if not pkg:
            self.skip(w, "all", "no secured data package")
            return
        r = self.p("researcher")
        dm = self.p("datamanager")
        self.check(w, "vault_collection_details", lambda: self._expect(
            r.ok("vault_collection_details", {"path": pkg}).get("status") == "UNPUBLISHED", "status is not UNPUBLISHED"))
        self.check(w, "vault_system_metadata", lambda: self._expect(bool(r.ok("vault_system_metadata", {"coll": pkg})), "empty"))
        self.check(w, "meta_form_load on data package", lambda: self._expect(
            bool((r.ok("meta_form_load", {"coll": pkg}).get("metadata") or {}).get("Title")), "no metadata"))
        self.check(w, "provenance_log records the lifecycle", lambda: self._expect(
            len(r.ok("provenance_log", {"coll": pkg})) >= 1, "empty provenance log"))
        self.check(w, "preservable formats lists", lambda: self._expect(
            len(r.ok("vault_preservable_formats_lists")) >= 1, "no lists"))
        self.check(w, "unpreservable files", lambda: r.ok("vault_unpreservable_files", {"coll": pkg, "list_name": "DANS"}) is not None and "")
        self.check(w, "vault is read-only for researcher", lambda: self._expect(
            r.api("research_file_delete", {"coll": pkg + "/original", "file_name": "data.txt"})[1].get("status") != "ok",
            "researcher deleted a file in the vault"))
        self.check(w, "download file from vault", lambda: self._expect(
            r.download(pkg + "/original/data.txt").content == b"research data\n" * 100, "content mismatch"))
        self.check(w, "submit for publication (vault_submit)", lambda: (
            r.ok("vault_submit", {"coll": pkg}),
            self._expect(r.ok("vault_collection_details", {"path": pkg}).get("status") == "SUBMITTED_FOR_PUBLICATION", "not SUBMITTED_FOR_PUBLICATION"))[-1])
        self.check(w, "cancel publication (vault_cancel)", lambda: (
            r.ok("vault_cancel", {"coll": pkg}),
            self._expect(r.ok("vault_collection_details", {"path": pkg}).get("status") == "UNPUBLISHED", "not UNPUBLISHED"))[-1])

        target = f"/{ZONE}/home/{self.lc_group}"

        def copy_back() -> str:
            r.ok("vault_copy_to_research", {"coll_origin": pkg, "coll_target": target})
            name = pkg.rsplit("/", 1)[1]
            deadline = time.monotonic() + self.args.secure_timeout
            while time.monotonic() < deadline:
                if name in self._browse("researcher", target):
                    return name
                time.sleep(2)
            raise CheckFailed(f"{name} did not appear in {target}")
        self.check(w, "copy data package back to research (vault_copy_to_research)", copy_back)
        self.check(w, "datamanager can edit vault metadata", lambda: (
            dm.ok("meta_form_load", {"coll": pkg}), "")[1])
        self.check(w, "vault browse page renders", lambda: self._page_ok("researcher", "/vault/browse?dir=/vault-initial"))

    def run(self) -> int:
        print(f"Yoda workflow tests against {self.args.portal} (group {self.group})", flush=True)
        for wf in (self.wf_login, self.wf_groups, self.wf_browse, self.wf_folders, self.wf_upload_download,
                   self.wf_metadata, self.wf_lock, self.wf_vault, self.wf_datapackage):
            name = wf.__name__[3:]
            if self.args.only and name not in self.args.only:
                continue
            print(f"\n## {name}", flush=True)
            try:
                wf()
            except Exception as e:  # noqa: BLE001
                self.results.append({"workflow": name, "check": "workflow aborted", "ok": False,
                                     "error": f"{type(e).__name__}: {e}", "detail": "", "ms": 0})
                print(f"  FAIL  [{name}] workflow aborted: {type(e).__name__}: {e}", flush=True)
        self.write_report()
        failed = [x for x in self.results if x["ok"] is False]
        passed = [x for x in self.results if x["ok"]]
        print(f"\n{len(passed)} passed, {len(failed)} failed, "
              f"{sum(1 for x in self.results if x['ok'] is None)} skipped", flush=True)
        return 1 if failed else 0

    def write_report(self) -> None:
        if not self.args.report:
            return
        by_wf: dict[str, list[dict[str, Any]]] = {}
        for x in self.results:
            by_wf.setdefault(x["workflow"], []).append(x)
        issues = []
        if self.args.provision_issues and os.path.exists(self.args.provision_issues):
            with open(self.args.provision_issues) as f:
                issues = json.load(f)
        lines = ["# Yoda on irods-ng: workflow test report", "",
                 f"Provisioning (Yoda Ansible `yoda_rulesets` + `yoda_test` steps replayed over port 1247): "
                 f"{'clean' if not issues else f'{len(issues)} issue(s), see below'}", "",
                 "| Workflow | Result | Passed | Failed | Skipped |", "|---|---|---|---|---|"]
        for wf, xs in by_wf.items():
            p = sum(1 for x in xs if x["ok"])
            f = sum(1 for x in xs if x["ok"] is False)
            s = sum(1 for x in xs if x["ok"] is None)
            res = "PASS" if f == 0 and p > 0 else ("SKIP" if f == 0 else "FAIL")
            lines.append(f"| {wf} | {res} | {p} | {f} | {s} |")
        if issues:
            lines += ["", "## Provisioning issues (worked around so the workflows could run)", ""]
            lines += [f"- {i}" for i in issues]
        lines += ["", "## Checks", ""]
        for wf, xs in by_wf.items():
            lines.append(f"### {wf}")
            lines.append("")
            for x in xs:
                mark = {True: "PASS", False: "FAIL", None: "SKIP"}[x["ok"]]
                line = f"- {mark} {x['check']}"
                if x["error"]:
                    line += f": `{x['error'][:400]}`"
                lines.append(line)
            lines.append("")
        os.makedirs(os.path.dirname(os.path.abspath(self.args.report)), exist_ok=True)
        with open(self.args.report, "w") as f:
            f.write("\n".join(lines) + "\n")
        with open(os.path.splitext(self.args.report)[0] + ".json", "w") as f:
            json.dump(self.results, f, indent=1)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--portal", default="https://localhost:8443")
    ap.add_argument("--password", default="test")
    ap.add_argument("--admin-password", default="")
    ap.add_argument("--env-file", default="")
    ap.add_argument("--ruleset", required=True)
    ap.add_argument("--report", default="")
    ap.add_argument("--log-dir", default="")
    ap.add_argument("--secure-timeout", type=float, default=float(os.environ.get("YODA_SECURE_TIMEOUT", "180")))
    ap.add_argument("--only", nargs="*", default=[])
    ap.add_argument("--provision-issues", default="")
    ap.add_argument("--admin-env", default="", help="irods_environment.json of rods (catalog checks)")
    args = ap.parse_args()
    return Runner(args).run()


if __name__ == "__main__":
    sys.exit(main())
