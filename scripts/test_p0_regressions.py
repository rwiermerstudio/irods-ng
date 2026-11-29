#!/usr/bin/env python3
"""Regression tests for the P0 defects of the 2026-11-29 code review (S1, S2, S3, C1, C2).

Runs against a live stack (rods-ctrl with the internal UDS and a rule engine, rods-mover)
as two ordinary users, alice and bob, plus the admin:

  S1  /v1/internal/msi on the public HTTP port refuses a plain user token, and the
      rule-engine path (msiSetACL, msiDataObjUnlink, msiDataObjRename, msiModAVUMetadata,
      msiRmColl) checks the caller's permissions instead of acting on any path.
  S2  DATA_OBJ_TRUNCATE needs write permission, and a mover failure is an error that
      leaves the catalog size alone.
  S3  a forged length in the post-TLS handshake closes the connection instead of making
      rods-ctrl allocate and wait for up to 4 GiB.
  C1  HTTP move of a data object works (it wrote a column that does not exist).
  C2  renaming a collection whose name contains `_` or `%` leaves look-alike siblings
      alone, and children of a collection with a non-ASCII name keep their names; for
      the HTTP, wire, rule (internal) and trash renames, and for quota usage.

Usage:
  test_p0_regressions.py --http http://127.0.0.1:8080 --port 1247 --ca-file server.crt \
      --admin-password pw --alice-password pw1 --bob-password pw2
"""
from __future__ import annotations

import argparse
import socket
import ssl
import struct
import sys
import time
import uuid

import requests
from irods.exception import iRODSException
from irods.rule import Rule
from irods.session import iRODSSession

IRL = "irods_rule_engine_plugin-irods_rule_language-instance"

failures = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global failures
    failures += 0 if cond else 1
    print(f"{'PASS' if cond else 'FAIL'}  {name}{'' if cond or not detail else f' ({detail})'}", flush=True)


class Http:
    def __init__(self, base: str, zone: str, user: str, password: str) -> None:
        self.base = base.rstrip("/")
        r = requests.post(f"{self.base}/v1/auth/login",
                          json={"username": user, "password": password, "zone_name": zone}, timeout=30)
        r.raise_for_status()
        self.h = {"Authorization": f"Bearer {r.json()['token']}"}

    def post(self, path: str, body: dict) -> requests.Response:
        return requests.post(f"{self.base}{path}", headers=self.h, json=body, timeout=60)

    def get(self, route: str, **params) -> requests.Response:
        return requests.get(f"{self.base}{route}", headers=self.h, params=params, timeout=60)

    def patch(self, path: str, body: dict) -> requests.Response:
        return requests.patch(f"{self.base}{path}", headers=self.h, json=body, timeout=60)


def wire_session(args, user: str, password: str) -> iRODSSession:
    return iRODSSession(
        host=args.host, port=args.port, zone=args.zone, user=user, password=password,
        authentication_scheme="pam_password",
        client_server_negotiation="request_server_negotiation", client_server_policy="CS_NEG_REQUIRE",
        encryption_algorithm="AES-256-CBC", encryption_key_size=32, encryption_num_hash_rounds=16,
        encryption_salt_size=8, ssl_context=ssl.create_default_context(cafile=args.ca_file),
    )


def put(sess: iRODSSession, path: str, data: bytes, **kw) -> None:
    with sess.data_objects.open(path, "w", **kw) as f:
        f.write(data)


def read(sess: iRODSSession, path: str) -> bytes:
    with sess.data_objects.open(path, "r") as f:
        return f.read()


def run_rule(sess: iRODSSession, body: str) -> bool:
    """True if the rule ran without an error."""
    try:
        Rule(sess, body=f"test {{ {body} }}", params={}, output="ruleExecOut", instance_name=IRL).execute()
        return True
    except iRODSException:
        return False


# --- S3: raw iRODS framing --------------------------------------------------------------

def _frame(msg_type: str, body: bytes = b"", int_info: int = 0) -> bytes:
    hdr = (f"<MsgHeader_PI>\n<type>{msg_type}</type>\n<msgLen>{len(body)}</msgLen>\n"
           f"<errorLen>0</errorLen>\n<bsLen>0</bsLen>\n<intInfo>{int_info}</intInfo>\n</MsgHeader_PI>\n").encode()
    return struct.pack(">I", len(hdr)) + hdr + body


def _read_frame(sock) -> tuple[str, bytes]:
    def exact(n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("closed")
            buf += chunk
        return buf

    (hlen,) = struct.unpack(">I", exact(4))
    hdr = exact(hlen).decode()

    def tag(t: str) -> str:
        return hdr.split(f"<{t}>", 1)[1].split(f"</{t}>", 1)[0]

    body = exact(int(tag("msgLen")))
    exact(int(tag("errorLen")) + int(tag("bsLen")))
    return tag("type"), body


def forged_tls_preamble_closes(args, which: str) -> tuple[bool, str]:
    """Negotiate TLS like a real client, then send a 4 GiB length for one of the two
    headers that follow the handshake. Returns (closed_quickly, detail)."""
    raw = socket.create_connection((args.host, args.port), timeout=10)
    startup = ("<StartupPack_PI>\n<irodsProt>0</irodsProt>\n<reconnFlag>0</reconnFlag>\n<connectCnt>0</connectCnt>\n"
               f"<proxyUser>alice</proxyUser>\n<proxyRcatZone>{args.zone}</proxyRcatZone>\n"
               f"<clientUser>alice</clientUser>\n<clientRcatZone>{args.zone}</clientRcatZone>\n"
               "<relVersion>rods4.3.0</relVersion>\n<apiVersion>d</apiVersion>\n"
               "<option>request_server_negotiation</option>\n</StartupPack_PI>\n").encode()
    raw.sendall(_frame("RODS_CONNECT", startup))
    t, _ = _read_frame(raw)
    if t != "RODS_CS_NEG_T":
        return False, f"expected RODS_CS_NEG_T, got {t}"
    raw.sendall(_frame("RODS_CS_NEG_T",
                       b"<CS_NEG_PI>\n<status>1</status>\n<result>cs_neg_result_kw=CS_NEG_USE_SSL;</result>\n</CS_NEG_PI>\n"))
    t, _ = _read_frame(raw)
    if t != "RODS_VERSION":
        return False, f"expected RODS_VERSION, got {t}"
    ctx = ssl.create_default_context(cafile=args.ca_file)
    tls = ctx.wrap_socket(raw, server_hostname=args.host)
    huge = struct.pack(">I", 0xFFFF_FFF0)
    if which == "first":
        tls.sendall(huge)
    else:
        hdr = _frame("p0", b"")[4:]
        tls.sendall(struct.pack(">I", len(hdr)) + hdr + huge)
    tls.settimeout(5)
    t0 = time.time()
    try:
        data = tls.recv(1)
        closed = data == b""
        detail = "" if closed else f"server sent {data!r}"
    except (socket.timeout, TimeoutError):
        closed, detail = False, "connection still open after 5 s (server is waiting for 4 GiB)"
    except (ConnectionError, ssl.SSLError, OSError):
        closed, detail = True, ""
    finally:
        tls.close()
    return closed and time.time() - t0 < 5, detail


# --- main -------------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--http", default="http://127.0.0.1:8080")
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--port", type=int, default=1247)
    ap.add_argument("--zone", default="tempZone")
    ap.add_argument("--ca-file", required=True)
    ap.add_argument("--admin-user", default="rods")
    ap.add_argument("--admin-password", required=True)
    ap.add_argument("--alice-password", required=True)
    ap.add_argument("--bob-password", required=True)
    ap.add_argument("--resource", default="demoResc", help="existing resource whose mover is up")
    args = ap.parse_args()

    z = args.zone
    run = uuid.uuid4().hex[:8]
    admin = Http(args.http, z, args.admin_user, args.admin_password)
    alice_h = Http(args.http, z, "alice", args.alice_password)
    bob_h = Http(args.http, z, "bob", args.bob_password)
    alice = wire_session(args, "alice", args.alice_password)
    bob = wire_session(args, "bob", args.bob_password)
    ahome, bhome = f"/{z}/home/alice/p0-{run}", f"/{z}/home/bob/p0-{run}"
    alice.collections.create(ahome)
    bob.collections.create(bhome)
    flaky = f"p0flaky{run}"
    try:
        # ---------------------------------------------------------------- S1
        victim = f"{bhome}/victim.txt"
        put(bob, victim, b"bob's data")
        r = alice_h.post("/v1/internal/msi", {"op": "read_object", "params": {"path": victim}})
        check("S1 public /v1/internal/msi refuses a user token (read_object)", r.status_code == 403,
              f"HTTP {r.status_code} {r.text[:120]}")
        s1http = f"{bhome}/s1-http"
        bob.collections.create(s1http)
        r = alice_h.post("/v1/internal/msi",
                         {"op": "set_acl", "params": {"path": s1http, "principal": "alice", "permission": "own"}})
        check("S1 public /v1/internal/msi refuses a user token (set_acl)", r.status_code == 403,
              f"HTTP {r.status_code} {r.text[:120]}")
        r = admin.post("/v1/internal/msi", {"op": "get_obj_type", "params": {"path": victim}})
        check("S1 public /v1/internal/msi still serves an admin token",
              r.status_code == 200 and r.json().get("data", {}).get("obj_type") == "-d", f"HTTP {r.status_code} {r.text[:120]}")

        acls = bob_h.get("/v1/acls", path=s1http).json().get("acls", [])
        check("S1 alice did not gain access to bob's collection",
              not any(a["principal_name"] == "alice" for a in acls), str(acls))

        # Rule-engine path (UDS): the msi runs as alice and must respect bob's ACLs.
        run_rule(alice, f'msiSetACL("default", "own", "alice", "{bhome}");')
        acls = bob_h.get("/v1/acls", path=bhome).json().get("acls", [])
        check("S1 msiSetACL as alice on bob's collection is refused",
              not any(a["principal_name"] == "alice" for a in acls), str(acls))
        run_rule(alice, f'msiModAVUMetadata("-d", "{victim}", "add", "p0attr", "x", "");')
        check("S1 msiModAVUMetadata as alice on bob's object is refused",
              not any(m.name == "p0attr" for m in bob.data_objects.get(victim).metadata.items()))
        run_rule(alice, f'msiDataObjRename("{victim}", "{ahome}/stolen.txt", "0", *s);')
        check("S1 msiDataObjRename as alice of bob's object is refused", bob.data_objects.exists(victim))
        run_rule(alice, f'msiDataObjUnlink("objPath={victim}++++forceFlag=", *s);')
        check("S1 msiDataObjUnlink as alice of bob's object is refused", bob.data_objects.exists(victim))
        bob.collections.create(f"{bhome}/empty")
        run_rule(alice, f'msiRmColl("{bhome}/empty", "forceFlag=", *s);')
        check("S1 msiRmColl as alice of bob's collection is refused", bob.collections.exists(f"{bhome}/empty"))
        run_rule(alice, f'msiCollCreate("{bhome}/planted", "1", *s);')
        check("S1 msiCollCreate as alice in bob's collection is refused", not bob.collections.exists(f"{bhome}/planted"))

        # ... while the same msis still work on alice's own data.
        own = f"{ahome}/own.txt"
        put(alice, own, b"alice's data")
        ok = run_rule(alice, f'msiDataObjRename("{own}", "{ahome}/own2.txt", "0", *s);')
        check("S1 msiDataObjRename on own object works", ok and alice.data_objects.exists(f"{ahome}/own2.txt"))
        ok = run_rule(alice, f'msiModAVUMetadata("-d", "{ahome}/own2.txt", "add", "p0attr", "x", "");')
        check("S1 msiModAVUMetadata on own object works", ok and any(
            m.name == "p0attr" for m in alice.data_objects.get(f"{ahome}/own2.txt").metadata.items()))
        ok = run_rule(alice, f'msiSetACL("default", "read", "bob", "{ahome}/own2.txt");')
        check("S1 msiSetACL on own object works", ok and any(
            a["principal_name"] == "bob" for a in alice_h.get("/v1/acls", path=f"{ahome}/own2.txt").json().get("acls", [])))
        ok = run_rule(alice, f'msiDataObjUnlink("objPath={ahome}/own2.txt++++forceFlag=", *s);')
        check("S1 msiDataObjUnlink on own object works", ok and not alice.data_objects.exists(f"{ahome}/own2.txt"))

        # ---------------------------------------------------------------- S2
        tvictim = f"{bhome}/truncate-me.txt"
        put(bob, tvictim, b"0123456789")
        bob_h.post("/v1/acls", {"path": tvictim, "principal": "alice", "permission": "read"})
        try:
            alice.data_objects.truncate(tvictim, 0)
            refused = False
        except iRODSException:
            refused = True
        check("S2 truncate with read-only access is refused", refused)
        check("S2 ... and the object keeps its size and bytes",
              bob.data_objects.get(tvictim).size == 10 and read(bob, tvictim) == b"0123456789")

        mine = f"{ahome}/truncate-own.txt"
        put(alice, mine, b"0123456789")
        alice.data_objects.truncate(mine, 4)
        check("S2 truncate of own object works", alice.data_objects.get(mine).size == 4 and read(alice, mine) == b"0123")

        # A mover that does not answer: the truncate must fail and leave the catalog alone.
        mover_url = next(r["mover_url"] for r in admin.get("/v1/resources").json() if r["name"] == args.resource)
        vault = next(r["vault_path"] for r in admin.get("/v1/resources").json() if r["name"] == args.resource)
        r = admin.post("/v1/resources", {"name": flaky, "kind": "unixfilesystem", "mover_url": mover_url, "vault_path": vault})
        check("S2 setup: second resource", r.status_code in (200, 201), r.text[:120])
        fobj = f"{ahome}/truncate-flaky.txt"
        put(alice, fobj, b"0123456789", destRescName=flaky)
        admin.patch(f"/v1/resources/{flaky}", {"field": "mover_url", "value": "http://127.0.0.1:9"})
        try:
            alice.data_objects.truncate(fobj, 2)
            failed = False
        except iRODSException:
            failed = True
        check("S2 truncate fails when the mover fails", failed)
        check("S2 ... and the catalog size is unchanged", alice.data_objects.get(fobj).size == 10,
              f"size {alice.data_objects.get(fobj).size}")
        admin.patch(f"/v1/resources/{flaky}", {"field": "mover_url", "value": mover_url})

        # ---------------------------------------------------------------- S3
        for which in ("first", "second"):
            closed, detail = forged_tls_preamble_closes(args, which)
            check(f"S3 forged 4 GiB length in the {which} post-TLS header closes the connection", closed, detail)

        # ---------------------------------------------------------------- C1
        alice.collections.create(f"{ahome}/c1")
        put(alice, f"{ahome}/c1/a.txt", b"c1")
        r = alice_h.post("/v1/objects/move", {"src": f"{ahome}/c1/a.txt", "dst": f"{ahome}/c1/b.txt"})
        check("C1 HTTP move of a data object succeeds", r.status_code == 200, f"HTTP {r.status_code} {r.text[:160]}")
        check("C1 ... and the object is at the new path",
              alice.data_objects.exists(f"{ahome}/c1/b.txt") and not alice.data_objects.exists(f"{ahome}/c1/a.txt"))

        # ---------------------------------------------------------------- C2
        def setup_c2(base: str) -> None:
            alice.collections.create(base)
            for c in ("run_1/child", "run-1/child", "runX1/child", "ü_1/sub/deeper"):
                alice.collections.create(f"{base}/{c}")
            put(alice, f"{base}/run-1/child/keep.txt", b"k")
            put(alice, f"{base}/ü_1/sub/deeper/x.txt", b"x")

        def verify_c2(label: str, base: str, new_ascii: str, new_uni: str) -> None:
            for c in ("run-1/child", "runX1/child"):
                check(f"C2 {label}: sibling {c} untouched", alice.collections.exists(f"{base}/{c}"))
            check(f"C2 {label}: object in sibling untouched", alice.data_objects.exists(f"{base}/run-1/child/keep.txt"))
            check(f"C2 {label}: renamed child is under the new name", alice.collections.exists(f"{new_ascii}/child"))
            check(f"C2 {label}: non-ASCII child keeps its name", alice.collections.exists(f"{new_uni}/sub/deeper"))
            check(f"C2 {label}: object below non-ASCII rename reachable",
                  alice.data_objects.exists(f"{new_uni}/sub/deeper/x.txt"))

        b = f"{ahome}/c2-http"
        setup_c2(b)
        alice_h.post("/v1/objects/move", {"src": f"{b}/run_1", "dst": f"{b}/moved"})
        alice_h.post("/v1/objects/move", {"src": f"{b}/ü_1", "dst": f"{b}/é"})
        verify_c2("HTTP", b, f"{b}/moved", f"{b}/é")

        b = f"{ahome}/c2-wire"
        setup_c2(b)
        for src, dst in ((f"{b}/run_1", f"{b}/moved"), (f"{b}/ü_1", f"{b}/é")):
            try:
                alice.collections.move(src, dst)
            except Exception as e:  # noqa: BLE001  (old servers drop the connection)
                print(f"note: wire rename {src} -> {dst}: {e!r}")
        verify_c2("wire", b, f"{b}/moved", f"{b}/é")

        b = f"{ahome}/c2-rule"
        setup_c2(b)
        run_rule(alice, f'msiDataObjRename("{b}/run_1", "{b}/moved", "1", *s);')
        run_rule(alice, f'msiDataObjRename("{b}/ü_1", "{b}/é", "1", *s);')
        verify_c2("rule", b, f"{b}/moved", f"{b}/é")

        b = f"{ahome}/c2-trash"
        setup_c2(b)
        for c in (f"{b}/run_1", f"{b}/ü_1"):
            try:
                alice.collections.remove(c, recurse=True)
            except Exception as e:  # noqa: BLE001
                print(f"note: trash {c}: {e!r}")
        tb = f"/{z}/trash/home/alice/p0-{run}/c2-trash"
        verify_c2("trash", b, f"{tb}/run_1", f"{tb}/ü_1")

        # Quota usage: a quota on q_1 must not count objects in q-1.
        alice.collections.create(f"{ahome}/q_1")
        alice.collections.create(f"{ahome}/q-1/sub")
        put(alice, f"{ahome}/q-1/sub/x.txt", b"12345")
        r = admin.post("/v1/quotas", {"collection_path": f"{ahome}/q_1", "max_objects": 100})
        q = next((q for q in admin.get("/v1/quotas").json() if q["collection_path"] == f"{ahome}/q_1"), None)
        check("C2 quota usage ignores look-alike sibling", q is not None and q["current_objects"] == 0, str(q))
    finally:
        for s, c in ((alice, ahome), (bob, bhome)):
            try:
                s.collections.remove(c, recurse=True, force=True)
            except Exception as e:  # noqa: BLE001
                print(f"note: cleanup of {c} failed: {e}")
        requests.delete(f"{admin.base}/v1/resources/{flaky}", headers=admin.h, timeout=30)
        alice.cleanup()
        bob.cleanup()

    print(f"\n{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
