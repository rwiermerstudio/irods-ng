#!/usr/bin/env python3
"""End-to-end Yoda workflow smoke test for the irods-ng appliance.

Drives the stock Yoda portal over HTTPS exactly like a browser (and like the Yoda team's own
API test suite in yoda-ruleset/tests): portal login, group manager, research folder creation,
upload, metadata form, lock/unlock, submit/unsubmit/reject/accept, securing into the vault by
the periodic jobs, vault browsing/system metadata/preservation checks, vault submit/cancel for
publication, revisions, search, and (optionally) WebDAV access through DavRODS.

Every run works on a fresh, uniquely named folder, so it can be run any number of times.
Exit status is 0 when every check passed.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ZONE = "tempZone"
RESULTS: List[Tuple[str, bool, str]] = []


class Portal:
    def __init__(self, base: str, user: str, password: str) -> None:
        self.base = base.rstrip("/")
        self.user = user
        self.s = requests.Session()
        self.s.trust_env = False  # talk to the local portal directly, never through a proxy
        self.s.verify = False
        r = self.s.get(f"{self.base}/user/login", timeout=60)
        r.raise_for_status()
        csrf = self._csrf(r.text)
        r = self.s.post(
            f"{self.base}/user/login",
            data={"csrf_token": csrf, "username": user, "password": password, "next": "/"},
            headers={"Referer": f"{self.base}/user/login"},
            timeout=120,
        )
        if r.status_code != 200 or "/user/login" in r.url or "/user/gate" in r.url:
            raise RuntimeError(f"portal login failed for {user} (HTTP {r.status_code}, url={r.url})")
        self.csrf = self._csrf(r.text)

    @staticmethod
    def _csrf(html: str) -> str:
        m = re.search(r"tokenValue: '([a-zA-Z0-9._-]*)'", html) or re.search(
            r'name="csrf_token"[^>]*value="([^"]+)"', html)
        if not m:
            raise RuntimeError("no CSRF token in portal response")
        return m.group(1)

    def api(self, fn: str, data: Dict[str, Any], ok: bool = True) -> Dict[str, Any]:
        r = self.s.post(
            f"{self.base}/api/{fn}",
            files={"csrf_token": (None, self.csrf), "data": (None, json.dumps(data))},
            headers={"Referer": self.base},
            timeout=300,
        )
        try:
            body = r.json()
        except ValueError:
            raise RuntimeError(f"/api/{fn}: HTTP {r.status_code}, non-JSON body: {r.text[:300]}")
        if ok and (r.status_code != 200 or body.get("status") != "ok"):
            debug = (body.pop("debug_info", None) or "").strip().splitlines()
            hint = f" ({debug[-1][:300]})" if debug else ""
            raise RuntimeError(f"/api/{fn} as {self.user}: HTTP {r.status_code}: {json.dumps(body)[:400]}{hint}")
        return body

    def upload(self, folder: str, name: str, content: bytes) -> None:
        files = {
            "csrf_token": (None, self.csrf),
            "filepath": (None, folder),
            "flowChunkNumber": (None, "1"),
            "flowChunkSize": (None, "10485760"),
            "flowCurrentChunkSize": (None, str(len(content))),
            "flowTotalSize": (None, str(len(content))),
            "flowIdentifier": (None, f"{len(content)}-{name}"),
            "flowFilename": (None, name),
            "flowRelativePath": (None, name),
            "flowTotalChunks": (None, "1"),
            "file": (name, content),
        }
        r = self.s.post(f"{self.base}/research/upload", files=files, headers={"Referer": self.base}, timeout=300)
        if r.status_code != 200:
            raise RuntimeError(f"upload of {name} failed: HTTP {r.status_code}: {r.text[:300]}")


def check(name: str, fn: Callable[[], Any]) -> Any:
    t0 = time.monotonic()
    try:
        res = fn()
        RESULTS.append((name, True, f"{(time.monotonic() - t0) * 1000:.0f} ms"))
        print(f"  PASS  {name}", flush=True)
        return res
    except Exception as e:  # noqa: BLE001
        RESULTS.append((name, False, str(e)))
        print(f"  FAIL  {name}: {e}", flush=True)
        return None


def wait_for(desc: str, fn: Callable[[], bool], timeout: float, kick: Optional[Callable[[], None]] = None) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if fn():
            return
        if kick:
            kick()
        time.sleep(5)
    raise RuntimeError(f"timed out after {timeout:.0f}s waiting for {desc}")


def kick_jobs() -> None:
    """Run the periodic Yoda jobs now instead of waiting for the timer (needs root)."""
    if os.geteuid() == 0:
        subprocess.run(["systemctl", "start", "yoda-jobs.service"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--portal", default="https://127.0.0.1")
    ap.add_argument("--davrods", default="", help="DavRODS URL, e.g. https://127.0.0.1:8446 (empty: skip)")
    ap.add_argument("--user", default="researcher")
    ap.add_argument("--datamanager", default="datamanager")
    ap.add_argument("--groupadmin", default="functionaladminpriv",
                    help="user allowed to create groups in category test-automation")
    ap.add_argument("--password", default=None)
    ap.add_argument("--password-file", default=None)
    ap.add_argument("--group", default="research-smoke-test")
    ap.add_argument("--metadata-file", default="/opt/irods-ng/yoda-ruleset/tests/files/default-3.json")
    ap.add_argument("--vault-timeout", type=float, default=600)
    args = ap.parse_args()

    password = args.password
    if password is None:
        path = args.password_file or "/dev/stdin"
        with open(path, encoding="utf-8") as f:
            password = f.read().strip("\r\n")

    group = args.group
    vault_group = "vault-" + group[len("research-"):]
    research = f"/{ZONE}/home/{group}"
    vault = f"/{ZONE}/home/{vault_group}"
    run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
    folder_name = f"smoke-{run_id}"
    folder = f"{research}/{folder_name}"
    print(f"Yoda workflow smoke test on {args.portal} (folder {folder})", flush=True)

    researcher = check(f"portal login as {args.user}", lambda: Portal(args.portal, args.user, password))
    dm = check(f"portal login as {args.datamanager}", lambda: Portal(args.portal, args.datamanager, password))
    ga = check(f"portal login as {args.groupadmin}", lambda: Portal(args.portal, args.groupadmin, password))
    if not researcher or not dm:
        return report()

    # --- Group manager -----------------------------------------------------------------------
    check("group manager: group_data lists research group",
          lambda: _assert(any(g.get("name") == group for g in _groups(researcher)), f"{group} not in group_data"))
    def _schemas() -> None:
        # Exactly what the group manager page uses: the schema list rendered into the page and
        # the select2 lookup of the "Metadata schema" field in the "Add group" form.
        p = ga or researcher
        page = p.s.get(f"{p.base}/group_manager/", timeout=120)
        page.raise_for_status()
        m = re.search(r"Yoda\.groupManager\.load\(.*?, (\[[^\]]*\]), '([^']*)'", page.text, re.S)
        _assert(m is not None and "default-3" in m.group(1), "no schemas in the group manager page")
        r = p.s.post(f"{p.base}/group_manager/get_schemas", data={"csrf_token": p.csrf, "query": ""},
                     headers={"Referer": f"{p.base}/group_manager/"}, timeout=120)
        r.raise_for_status()
        schemas = r.json().get("schemas", [])
        _assert("default-3" in schemas, f"default-3 not offered in the Add group form: {schemas}")
    check("group manager: metadata schemas selectable", _schemas)
    if ga:
        tmp_group = f"research-smoke-tmp-{run_id}".lower()

        def _create_delete_group() -> None:
            ga.api("group_create", {"group_name": tmp_group, "category": "test-automation",
                                    "subcategory": "smoke-test", "schema_id": "default-3",
                                    "expiration_date": "", "description": "smoke test",
                                    "data_classification": "unspecified", "sram_co": False})
            _assert(any(g.get("name") == tmp_group for g in _groups(ga)), "new group not listed")
            ga.api("group_delete", {"group_name": tmp_group})
        check("group manager: create and delete a research group", _create_delete_group)

    # --- Research space ----------------------------------------------------------------------
    def _research_root() -> None:
        # What the portal's Research page loads first.
        researcher.api("research_collection_details", {"path": f"/{ZONE}/home"})
        res = researcher.api("browse_folder", {"coll": f"/{ZONE}/home", "offset": 0, "limit": 200,
                                               "sort_order": "asc", "sort_on": "name", "space": "Space.RESEARCH"})
        names = [i.get("name") for i in res["data"]["items"]]
        _assert("research-initial" in names and group.split("/")[-1] in names,
                f"research workspaces not listed for {args.user}: {names}")
    check("research: workspace list on the Research page", _research_root)
    check("research: browse group folder", lambda: researcher.api("browse_folder", {"coll": research}))
    check("research: create folder", lambda: researcher.api(
        "research_folder_add", {"coll": research, "new_folder_name": folder_name}))
    check("research: upload files", lambda: [
        researcher.upload(f"/{group}/{folder_name}", "hello.txt", b"Hello Yoda on irods-ng!\n"),
        researcher.upload(f"/{group}/{folder_name}", "data.csv", b"a,b\n1,2\n"),
    ])
    check("research: uploaded files are listed", lambda: _assert(
        {"hello.txt", "data.csv"} <= {i["name"] for i in researcher.api("browse_folder", {"coll": folder})["data"]["items"]},
        "uploaded files missing"))
    check("research: copy and rename a file", lambda: [
        researcher.api("research_file_copy", {"filepath": f"{folder}/hello.txt", "new_filepath": f"{folder}/hello-copy.txt", "overwrite": False}),
        researcher.api("research_file_rename", {"new_file_name": "hello-renamed.txt", "coll": folder, "org_file_name": "hello-copy.txt"}),
        researcher.api("research_file_delete", {"coll": folder, "file_name": "hello-renamed.txt"}),
    ])
    check("research: collection details", lambda: researcher.api("research_collection_details", {"path": folder}))

    def _save_metadata() -> None:
        form = researcher.api("meta_form_load", {"coll": folder})["data"]
        schema = form["schema"]["$id"].rstrip("/").split("/")[-2]
        meta_file = args.metadata_file
        candidate = os.path.join(os.path.dirname(meta_file), f"{schema}.json")
        if os.path.exists(candidate):
            meta_file = candidate
        with open(meta_file, encoding="utf-8") as f:
            metadata = json.load(f)
        researcher.api("meta_form_save", {"coll": folder, "metadata": metadata})
        names = {i["name"] for i in researcher.api("browse_folder", {"coll": folder})["data"]["items"]}
        _assert("yoda-metadata.json" in names, "yoda-metadata.json not created")
    check("metadata: load form and save metadata", _save_metadata)

    def status_is(p: Portal, wanted: str) -> Callable[[], bool]:
        return lambda: p.api("research_collection_details", {"path": folder})["data"]["status"] == wanted

    def transition(p: Portal, fn: str, wanted: str) -> None:
        p.api(fn, {"coll": folder})
        wait_for(f"folder status {wanted or 'FOLDER'}", status_is(p, wanted), 60)

    check("folder: lock", lambda: transition(researcher, "folder_lock", "LOCKED"))
    check("folder: get locks", lambda: _assert(
        any(str(l).endswith("/" + folder_name) for l in researcher.api("folder_get_locks", {"coll": folder})["data"]),
        "lock not listed"))
    check("folder: unlock", lambda: transition(researcher, "folder_unlock", ""))
    check("folder: submit", lambda: transition(researcher, "folder_submit", "SUBMITTED"))
    check("folder: unsubmit", lambda: transition(researcher, "folder_unsubmit", ""))
    check("folder: resubmit", lambda: transition(researcher, "folder_submit", "SUBMITTED"))
    check("datamanager: reject", lambda: transition(dm, "folder_reject", "REJECTED"))
    check("folder: resubmit after reject", lambda: transition(researcher, "folder_submit", "SUBMITTED"))
    check("datamanager: accept", lambda: transition(dm, "folder_accept", "ACCEPTED"))

    # --- Vault -------------------------------------------------------------------------------
    def vault_package() -> Optional[str]:
        items = dm.api("browse_collections", {"coll": vault, "sort_order": "desc"})["data"]["items"]
        for it in items:
            if it["name"].startswith(folder_name + "["):
                return f"{vault}/{it['name']}"
        return None

    def _secured() -> None:
        wait_for("folder to be secured in the vault", lambda: status_is(researcher, "")() and vault_package() is not None,
                 args.vault_timeout, kick=kick_jobs)
    check("vault: folder secured into vault by copy-to-vault job", _secured)
    pkg = vault_package()
    if pkg:
        print(f"        vault package: {pkg}", flush=True)
        check("vault: browse vault", lambda: dm.api("browse_folder", {"coll": vault}))
        check("vault: package files present", lambda: _assert(
            "hello.txt" in json.dumps(dm.api("browse_folder", {"coll": f"{pkg}/original"}, ok=False)) or
            "hello.txt" in json.dumps(dm.api("browse_folder", {"coll": pkg})), "hello.txt not in vault package"))
        check("vault: collection details (UNPUBLISHED)", lambda: _assert(
            dm.api("vault_collection_details", {"path": pkg})["data"]["status"] == "UNPUBLISHED", "unexpected vault status"))
        check("vault: system metadata", lambda: dm.api("vault_system_metadata", {"coll": pkg}))
        check("vault: preservable formats lists", lambda: dm.api("vault_preservable_formats_lists", {}))
        check("vault: unpreservable files (4TU)", lambda: dm.api("vault_unpreservable_files", {"coll": pkg, "list_name": "4TU"}))
        check("vault: metadata form load", lambda: dm.api("meta_form_load", {"coll": pkg}))
        check("vault: publication terms", lambda: researcher.api("vault_get_publication_terms", {}))
        check("vault: revoke and grant research group read access", lambda: [
            dm.api("revoke_read_access_research_group", {"coll": pkg}),
            dm.api("grant_read_access_research_group", {"coll": pkg}),
        ])

        def vstatus(wanted: str) -> Callable[[], bool]:
            return lambda: dm.api("vault_collection_details", {"path": pkg})["data"]["status"] == wanted

        def _submit_cancel() -> None:
            researcher.api("vault_submit", {"coll": pkg})
            wait_for("SUBMITTED_FOR_PUBLICATION", vstatus("SUBMITTED_FOR_PUBLICATION"), 120, kick=kick_jobs)
            researcher.api("vault_cancel", {"coll": pkg})
            wait_for("UNPUBLISHED", vstatus("UNPUBLISHED"), 120, kick=kick_jobs)
        check("vault: submit for publication and cancel", _submit_cancel)
        check("vault: copy package back to research space", lambda: researcher.api(
            "vault_copy_to_research", {"coll_origin": pkg, "coll_target": research}))

    # --- Revisions, search, statistics ---------------------------------------------------------
    def _revisions() -> None:
        researcher.upload(f"/{group}/{folder_name}", "hello.txt", b"Hello again, new version!\n")
        def has_revision() -> bool:
            res = researcher.api("revisions_search_on_filename", {"searchString": "hello.txt", "offset": 0, "limit": 10})
            return res["data"].get("total", 0) > 0
        wait_for("a revision of hello.txt", has_revision, 300, kick=kick_jobs)
        researcher.api("revisions_list", {"path": f"{folder}/hello.txt"})
    check("revisions: new version creates a revision", _revisions)
    check("search: file name search", lambda: _assert(
        researcher.api("search", {"search_string": "hello", "search_type": "filename", "offset": 0, "limit": 10,
                                  "sort_order": "asc", "sort_on": "name"})["data"]["total"] > 0,
        "no search results"))
    check("statistics: resource and group statistics", lambda: dm.api("resource_category_stats", {}))

    # --- DavRODS -------------------------------------------------------------------------------
    if args.davrods:
        def _webdav() -> None:
            url = f"{args.davrods.rstrip('/')}/{group}/{folder_name}/hello.txt"
            last = None
            for _ in range(24):
                try:
                    r = requests.get(url, auth=(args.user, password), verify=False, timeout=30,
                                     proxies={"http": "", "https": ""})
                    if r.status_code == 200 and b"Hello" in r.content:
                        return
                    last = f"HTTP {r.status_code}"
                except requests.RequestException as e:
                    last = repr(e)
                time.sleep(5)
            raise RuntimeError(f"WebDAV GET {url} failed: {last}")
        check("davrods: download file over WebDAV", _webdav)

    return report()


def _groups(p: Portal) -> List[Dict[str, Any]]:
    data = p.api("group_data", {})["data"]
    out: List[Dict[str, Any]] = []
    for cat in data.get("group_hierarchy", {}).values():
        for sub in cat.values():
            for name, props in sub.items():
                out.append({"name": name, **(props if isinstance(props, dict) else {})})
    return out


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def report() -> int:
    failed = [r for r in RESULTS if not r[1]]
    print(f"\nYoda smoke test: {len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed", flush=True)
    for name, _ok, msg in failed:
        print(f"  FAILED: {name}: {msg}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
