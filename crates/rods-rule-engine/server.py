#!/usr/bin/env python3
"""Persistent Stock Yoda Rule Engine daemon for rods-ng.

Loads unmodified UtrechtUniversity/yoda-ruleset (both Python PREP modules and
iRODS Rule Language .r files) and executes rules dispatched by rods-ctrl over
HTTP (EXEC_MY_RULE_AN).
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import http.server
import importlib
import json
import os
import re
import shlex
import socketserver
import subprocess
import tempfile
import sys
import threading
import time
import traceback
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

import requests

try:
    import orjson as _orjson

    def _json_loads(raw: bytes) -> Any:
        return _orjson.loads(raw)

    def _json_dumps(obj: Any) -> bytes:
        return _orjson.dumps(obj)
except ImportError:
    def _json_loads(raw: bytes) -> Any:
        return json.loads(raw)

    def _json_dumps(obj: Any) -> bytes:
        return json.dumps(obj).encode("utf-8")

ENGINE_DIR = os.path.dirname(os.path.abspath(__file__))
if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)

# Yoda ruleset imports sqlcipher3 at module load time (for token DB).
# On architectures without sqlcipher3-binary wheels (e.g. aarch64), fall back to stdlib sqlite3.
try:
    import sqlcipher3  # type: ignore  # noqa: F401
except ImportError:
    import sqlite3 as _sqlite3
    import types as _types

    _shim = _types.ModuleType("sqlcipher3")
    _shim.dbapi2 = _sqlite3  # type: ignore[attr-defined]
    for _attr in dir(_sqlite3):
        if not _attr.startswith("__"):
            setattr(_shim, _attr, getattr(_sqlite3, _attr))
    sys.modules["sqlcipher3"] = _shim
    sys.modules["sqlcipher3.dbapi2"] = _sqlite3

import irods_types  # noqa: E402
from irl import RULE_ERRORS, IRLEngine, IRLFail  # noqa: E402
from pep_proxies import PepDenied, build_pep_rule_args  # noqa: E402


import signal
import socket
import urllib3.connection
import urllib3.connectionpool


class _UnixHTTPConnection(urllib3.connection.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 30.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class _UnixHTTPConnectionPool(urllib3.connectionpool.HTTPConnectionPool):
    def __init__(self, socket_path: str, maxsize: int = 32, timeout: float = 30.0) -> None:
        self._socket_path = socket_path
        super().__init__("localhost", maxsize=maxsize, timeout=timeout)

    def _new_conn(self) -> _UnixHTTPConnection:
        return _UnixHTTPConnection(self._socket_path, timeout=self.timeout.connect_timeout or 30.0)


class _UnixSocketHTTPAdapter(requests.adapters.HTTPAdapter):
    def __init__(self, socket_path: str, pool_maxsize: int = 32) -> None:
        self._socket_path = socket_path
        self._uds_pool = _UnixHTTPConnectionPool(socket_path, maxsize=pool_maxsize)
        super().__init__(pool_connections=1, pool_maxsize=pool_maxsize)

    def get_connection(self, url: str, proxies: Any = None) -> Any:
        return self._uds_pool

    def get_connection_with_tls_context(self, request: Any, verify: Any, proxies: Any = None, cert: Any = None) -> Any:
        return self._uds_pool


class _ThreadLocalHTTP:
    def __init__(self) -> None:
        self._local = threading.local()
        self._uds_path: Optional[str] = None

    def configure_uds(self, sock_path: str) -> None:
        self._uds_path = sock_path
        self._local = threading.local()

    def session(self) -> requests.Session:
        s = getattr(self._local, "session", None)
        if s is None:
            s = requests.Session()
            adapter = requests.adapters.HTTPAdapter(pool_connections=16, pool_maxsize=32)
            s.mount("http://", adapter)
            s.mount("https://", adapter)
            if self._uds_path:
                s.mount("http+unix://", _UnixSocketHTTPAdapter(self._uds_path, pool_maxsize=32))
            self._local.session = s
        return s


_HTTP = _ThreadLocalHTTP()


def _make_rei(
    client_user: str,
    client_zone: str,
    proxy_user: str,
    proxy_zone: str,
    is_admin: bool,
) -> Any:
    return SimpleNamespace(
        rsComm=SimpleNamespace(
            apiInx=625,
            clientUser=SimpleNamespace(userName=client_user, rodsZone=client_zone),
            proxyUser=SimpleNamespace(userName=proxy_user, rodsZone=proxy_zone),
        ),
        _is_admin=is_admin,
        _collection={"name": ""},
        _data_object={"object_path": "", "write_flag": 0},
        _operation_type=0,
    )


CAT_INSUFFICIENT_PRIVILEGE_LEVEL = -830000
RULE_ENGINE_ERROR = -1097000

# What a call to rods-ctrl can raise: RuntimeError for an error response from the
# genquery endpoints, ValueError for a body that is not JSON, RequestException for a
# network error or timeout.
_CTRL_ERRORS = (RuntimeError, ValueError, requests.RequestException)


def run_policy(label: str, fn: Any, rule_args: Any, callback: Any, rei: Any) -> Optional[Tuple[int, str]]:
    """Run a Python policy (PEP) of the ruleset: None if it allows the operation, else
    (code, reason). A policy says no with msiOprDisallowed (PepDenied), `fail` (IRLFail)
    or an assert. Any other exception is a bug in the policy, which denies the operation
    as well (fail closed) with RULE_ENGINE_ERROR."""
    try:
        fn(rule_args, callback, rei)
        return None
    except PepDenied as d:
        return d.code, d.reason
    except IRLFail as f:
        return f.code, f.msg or callback._last_log
    except AssertionError:
        return -130000, callback._last_log or f"{label} denied operation"
    except Exception as e:  # noqa: BLE001 - policy code belongs to the ruleset and may raise anything
        sys.stderr.write(f"[rods-rule-engine] {label} error: {e}\n{traceback.format_exc()}\n")
        return RULE_ENGINE_ERROR, str(e)


class Callback:
    """iRODS PREP callback gateway backed by rods-ctrl internal HTTP APIs,
    loaded stock Python rules, and the IRL (.r) interpreter.
    """

    def __init__(
        self,
        ctrl_url: str,
        session_token: str,
        rei: Any,
        py_rules: Dict[str, Any],
        irl_engine: IRLEngine,
        pep_depth: int = 0,
    ) -> None:
        self._ctrl_url = ctrl_url.rstrip("/")
        self._token = session_token
        self._rei = rei
        self._py_rules = py_rules
        self._irl = irl_engine
        self._pep_depth = pep_depth
        self._last_log: str = ""
        self.stdout_parts: List[str] = []
        self.stderr_parts: List[str] = []
        self._open_fds: Dict[int, Dict[str, Any]] = {}
        # >0 while a msiSudo* action (or the server-side policy it triggers, such as
        # acCreateUserZoneCollections on mkgroup) runs with elevated privileges.
        self._elevated = 0
        self._next_fd = 10

    def _headers(self) -> Dict[str, str]:
        hdrs = {"Authorization": f"Bearer {self._token}"}
        if _INTERNAL_SECRET:
            hdrs["X-Rods-Internal-Secret"] = _INTERNAL_SECRET
        if self._pep_depth > 0:
            hdrs["X-Rods-Pep-Depth"] = str(self._pep_depth)
        return hdrs

    def _exec_genquery1(
        self,
        selects: List[List[Any]],
        conditions: List[List[Any]],
        max_rows: int = 10000,
        row_offset: int = 0,
        options: int = 0,
        as_admin: bool = False,
    ) -> Tuple[List[List[str]], int]:
        resp = _HTTP.session().post(
            f"{self._ctrl_url}/v1/internal/genquery1",
            headers=self._headers(),
            json={
                "selects": selects,
                "conditions": conditions,
                "max_rows": max_rows,
                "row_offset": row_offset,
                "options": options,
                "as_admin": as_admin,
            },
            timeout=30,
        )
        if resp.status_code != 200:
            raise RuntimeError(f"genquery1 failed ({resp.status_code}): {resp.text}")
        data = resp.json()
        return data.get("rows", []), int(data.get("total_row_count", 0))

    def _exec_genquery2(self, query: str, limit: Optional[int] = None) -> List[List[str]]:
        payload: Dict[str, Any] = {"query": query, "sql_only": False}
        if limit is not None:
            payload["limit"] = limit
        resp = _HTTP.session().post(
            f"{self._ctrl_url}/v1/query",
            headers=self._headers(),
            json=payload,
            timeout=30,
        )
        if resp.status_code != 200:
            raise RuntimeError(f"genquery2 failed ({resp.status_code}): {resp.text}")
        data = resp.json()
        return [["" if c is None else str(c) for c in row] for row in data.get("rows", [])]

    def _msi_rpc(
        self, op: str, params: Dict[str, Any], as_admin: bool = False, timeout: Optional[float] = 30
    ) -> Dict[str, Any]:
        resp = _HTTP.session().post(
            f"{self._ctrl_url}/v1/internal/msi",
            headers=self._headers(),
            json={"op": op, "params": params, "as_admin": as_admin},
            timeout=timeout,
        )
        if resp.status_code != 200:
            return {"status": -154000, "data": {"error": resp.text}}
        return resp.json()

    @staticmethod
    def _ok(*args: Any) -> Dict[str, Any]:
        return {"status": True, "code": 0, "arguments": list(args)}

    @staticmethod
    def _err(code: int, *args: Any) -> Dict[str, Any]:
        return {"status": False, "code": code, "arguments": list(args)}

    # --- Output / Logging ---
    def writeString(self, target: str, text: str) -> Dict[str, Any]:
        s = str(text)
        if target in ("stdout", "ruleExecOut"):
            self.stdout_parts.append(s)
        elif target == "stderr":
            self.stderr_parts.append(s)
        elif target == "serverLog":
            sys.stderr.write(f"[yoda-rule] {s}\n")
            sys.stderr.flush()
        return self._ok(target, text)

    def writeLine(self, target: str, text: str) -> Dict[str, Any]:
        s = str(text) + "\n"
        if target in ("stdout", "ruleExecOut"):
            self.stdout_parts.append(s)
        elif target == "stderr":
            self.stderr_parts.append(s)
        elif target == "serverLog":
            self._last_log = str(text)
            sys.stderr.write(f"[yoda-rule] {text}\n")
            sys.stderr.flush()
        return self._ok(target, text)

    def msiWriteRodsLog(self, msg: str, status: int = 0) -> Dict[str, Any]:
        self._last_log = str(msg)
        sys.stderr.write(f"[rodsLog] {msg}\n")
        sys.stderr.flush()
        return self._ok(msg, status)

    def msiOprDisallowed(self) -> Dict[str, Any]:
        raise PepDenied(-130000, self._last_log or "Operation disallowed by policy")

    def msiDeleteDisallowed(self) -> Dict[str, Any]:
        raise PepDenied(-818000, self._last_log or "Delete disallowed by policy")

    def msiExit(self, code: Any, msg: str = "") -> Dict[str, Any]:
        raise IRLFail(int(code) if str(code).lstrip("-").isdigit() else -1, str(msg))

    def msiGetIcatTime(self, out_ts: str = "", fmt: str = "unix") -> Dict[str, Any]:
        if fmt == "human":
            ts = time.strftime("%Y-%m-%d.%H:%M:%S", time.gmtime())
        else:
            ts = f"{int(time.time()):011d}"
        return self._ok(ts, fmt)

    def msiBytesBufToStr(self, buf: Any, out_str: str = "") -> Dict[str, Any]:
        if isinstance(buf, irods_types.BytesBuf):
            s = buf.get_bytes().decode("utf-8", errors="replace")
        elif isinstance(buf, (bytes, bytearray)):
            s = buf.decode("utf-8", errors="replace")
        else:
            s = str(buf)
        return self._ok(buf, s)

    def msiString2KeyValPair(self, inp: str, kvp: Any) -> Dict[str, Any]:
        if not isinstance(kvp, irods_types.KeyValPair):
            kvp = irods_types.KeyValPair()
        for part in str(inp).split("++++"):
            if "=" in part:
                k, v = part.split("=", 1)
                kvp.set(k.strip(), v.strip())
        return self._ok(inp, kvp)

    def msiAddKeyVal(self, kvp: Any, key: str, val: str) -> Dict[str, Any]:
        if not isinstance(kvp, irods_types.KeyValPair):
            kvp = irods_types.KeyValPair()
        kvp.set(str(key), str(val))
        return self._ok(kvp, key, val)

    def uuChopPath(self, path: str, parent: str = "", basename: str = "") -> Dict[str, Any]:
        p = str(path).rstrip("/")
        if "/" in p:
            par, base = p.rsplit("/", 1)
            par = par or "/"
        else:
            par, base = "/", p
        return self._ok(path, par, base)

    def iiFolderLockChange(self, root_coll: str, lock_it: str, status: str = "") -> Dict[str, Any]:
        """Fast native implementation of Yoda's iiFolderLockChange (sets/removes org_lock
        on root_coll, all descendant collections & data objects, and ancestor collections).
        """
        root = str(root_coll).rstrip("/")
        action = "add" if str(lock_it) == "lock" else "rm"
        attr = "org_lock"
        # 1. Root collection itself
        self._msi_rpc(
            "mod_avu",
            {"action": action, "obj_type": "-C", "target": root, "attr": attr, "val": root, "unit": ""},
            as_admin=True,
        )
        # 2. Ancestor collections up to /<zone>/home
        parts = root.split("/")
        # parts: ['', zone, 'home', group, ...] -> ancestors from depth 4 up to len-1
        for i in range(4, len(parts)):
            anc = "/".join(parts[:i])
            self._msi_rpc(
                "mod_avu",
                {"action": action, "obj_type": "-C", "target": anc, "attr": attr, "val": root, "unit": ""},
                as_admin=True,
            )
        # 3. Descendant collections
        try:
            sub_colls, _ = self._exec_genquery1(
                [[501, 1]], [[501, f"like '{root}/%'"]], max_rows=10000, as_admin=True
            )
            for row in sub_colls:
                self._msi_rpc(
                    "mod_avu",
                    {"action": action, "obj_type": "-C", "target": row[0], "attr": attr, "val": root, "unit": ""},
                    as_admin=True,
                )
            # 4. Data objects in root and descendants
            objs_here, _ = self._exec_genquery1(
                [[501, 1], [403, 1]], [[501, f"= '{root}'"]], max_rows=10000, as_admin=True
            )
            objs_sub, _ = self._exec_genquery1(
                [[501, 1], [403, 1]], [[501, f"like '{root}/%'"]], max_rows=10000, as_admin=True
            )
            for row in objs_here + objs_sub:
                self._msi_rpc(
                    "mod_avu",
                    {"action": action, "obj_type": "-d", "target": f"{row[0]}/{row[1]}", "attr": attr, "val": root, "unit": ""},
                    as_admin=True,
                )
        except _CTRL_ERRORS as e:
            sys.stderr.write(f"[rods-rule-engine] iiFolderLockChange tree error: {e}\n")
            return self._ok(root_coll, lock_it, "1")
        return self._ok(root_coll, lock_it, "0")

    # --- Object / Collection / Stat / Access ---
    def msiGetObjType(self, path: str, out_type: str = "") -> Dict[str, Any]:
        r = self._msi_rpc("get_obj_type", {"path": str(path)})
        if r["status"] != 0:
            return self._err(r["status"], path, "")
        return self._ok(path, r["data"].get("obj_type", ""))

    def msiObjStat(self, path: str, stat_out: Any = None) -> Dict[str, Any]:
        r = self._msi_rpc("obj_stat", {"path": str(path)})
        if r["status"] != 0:
            return self._err(r["status"], path, stat_out)
        return self._ok(path, irods_types.RodsObjStat(r["data"]))

    def msiCheckAccess(self, path: str, perm: str, out_flag: int = 0) -> Dict[str, Any]:
        r = self._msi_rpc("check_access", {"path": str(path), "permission": str(perm)})
        allowed = 1 if r.get("data", {}).get("allowed") else 0
        return self._ok(path, perm, allowed)

    def _privileged(self) -> bool:
        """iRODS honours admin mode (msiSetACL "admin:...", msiCreateCollByAdmin) only for
        a rodsadmin client, or inside a privileged server operation (msiSudo*)."""
        return bool(getattr(self._rei, "_is_admin", False)) or self._elevated > 0

    def msiSetACL(self, recursive: str, access: str, user: str, path: str) -> Dict[str, Any]:
        is_admin = str(access).startswith("admin:")
        perm = str(access).split(":", 1)[1] if is_admin else str(access)
        if is_admin and not self._privileged():
            return self._err(CAT_INSUFFICIENT_PRIVILEGE_LEVEL, recursive, access, user, path)
        r = self._msi_rpc(
            "set_acl",
            {
                "path": str(path),
                "principal": str(user),
                "permission": perm,
                "recursive": str(recursive) == "recursive",
            },
            as_admin=is_admin,
        )
        if r["status"] != 0:
            return self._err(r["status"], recursive, access, user, path)
        return self._ok(recursive, access, user, path)

    def msiCollCreate(self, path: str, flags: Any = 1, status: Any = 0) -> Dict[str, Any]:
        r = self._msi_rpc("coll_create", {"path": str(path), "recursive": str(flags) != "0"})
        if r["status"] != 0:
            return self._err(r["status"], path, flags, r["status"])
        return self._ok(path, flags, 0)

    def msiRmColl(self, path: str, flags: str = "", status: Any = 0) -> Dict[str, Any]:
        r = self._msi_rpc("rm_coll", {"path": str(path)})
        if r["status"] != 0:
            return self._err(r["status"], path, flags, r["status"])
        return self._ok(path, flags, 0)

    # --- Data Object File Descriptor I/O ---
    def msiDataObjCreate(self, path: str, options: str = "", fd: int = 0) -> Dict[str, Any]:
        new_fd = self._next_fd
        self._next_fd += 1
        self._open_fds[new_fd] = {"path": str(path), "buf": bytearray(), "pos": 0, "dirty": True}
        return self._ok(path, options, new_fd)

    def msiDataObjOpen(self, inp: str, fd: int = 0) -> Dict[str, Any]:
        # inp can be "objPath=/tempZone/...++++openFlags=O_RDONLY" or just "/tempZone/..."
        path = str(inp)
        writable = False
        if "objPath=" in path:
            parts = dict(p.split("=", 1) for p in path.split("++++") if "=" in p)
            path = parts.get("objPath", path)
            flags = parts.get("openFlags", "")
            writable = ("O_WRONLY" in flags) or ("O_RDWR" in flags) or ("O_CREAT" in flags)
        new_fd = self._next_fd
        if not writable:
            # Read-only: read ranges from rods-ctrl on demand instead of loading the object.
            r = self._msi_rpc("read_object", {"path": path, "offset": 0, "length": 0})
            if r["status"] != 0:
                return self._err(r["status"], inp, -1)
            self._next_fd += 1
            self._open_fds[new_fd] = {
                "path": path, "buf": None, "size": int(r["data"].get("size", 0)), "pos": 0, "dirty": False,
            }
            return self._ok(inp, new_fd)
        # Writable: rule writes are small (metadata JSON); buffer them and write on close.
        buf = bytearray()
        r = self._msi_rpc("read_object", {"path": path})
        if r["status"] == 0:
            buf = bytearray(base64.b64decode(r["data"].get("content_b64", "")))
        elif r["status"] != -310000:
            return self._err(r["status"], inp, -1)
        self._next_fd += 1
        self._open_fds[new_fd] = {"path": path, "buf": buf, "pos": 0, "dirty": False}
        return self._ok(inp, new_fd)

    _READ_RPC_MAX = 8 * 1024 * 1024

    def _read_range(self, path: str, offset: int, length: int) -> Optional[bytes]:
        """Read [offset, offset+length) from rods-ctrl in pieces; None on error."""
        out = bytearray()
        while length > 0:
            n = min(length, self._READ_RPC_MAX)
            r = self._msi_rpc("read_object", {"path": path, "offset": offset, "length": n})
            if r["status"] != 0:
                return None
            piece = base64.b64decode(r["data"].get("content_b64", ""))
            out += piece
            if len(piece) < n:
                break
            offset += n
            length -= n
        return bytes(out)

    def msiDataObjRead(self, fd: Any, length: Any, out_buf: Any = None) -> Dict[str, Any]:
        info = self._open_fds.get(int(fd))
        if not info:
            return self._err(-154000, fd, length, irods_types.BytesBuf(b""))
        n = int(length)
        pos = info["pos"]
        if info["buf"] is None:
            n = max(0, min(n, info["size"] - pos))
            chunk = self._read_range(info["path"], pos, n) if n else b""
            if chunk is None:
                return self._err(-154000, fd, length, irods_types.BytesBuf(b""))
        else:
            chunk = bytes(info["buf"][pos : pos + n])
        info["pos"] = pos + len(chunk)
        return self._ok(fd, length, irods_types.BytesBuf(chunk, len(chunk)))

    def msiDataObjWrite(self, fd: Any, data: Any, out_len: int = 0) -> Dict[str, Any]:
        info = self._open_fds.get(int(fd))
        if not info or info["buf"] is None:
            return self._err(-154000, fd, data, 0)
        raw = data.get_bytes() if isinstance(data, irods_types.BytesBuf) else (
            data if isinstance(data, (bytes, bytearray)) else str(data).encode("utf-8")
        )
        pos = info["pos"]
        end = pos + len(raw)
        if end > len(info["buf"]):
            info["buf"].extend(b"\x00" * (end - len(info["buf"])))
        info["buf"][pos:end] = raw
        info["pos"] = end
        info["dirty"] = True
        return self._ok(fd, data, len(raw))

    def msiDataObjClose(self, fd: Any, status: int = 0) -> Dict[str, Any]:
        info = self._open_fds.pop(int(fd), None)
        if info and info["dirty"]:
            w = self._msi_rpc(
                "write_object",
                {"path": info["path"], "content_b64": base64.b64encode(bytes(info["buf"])).decode("ascii")},
                timeout=None,
            )
            if w["status"] != 0:
                return self._err(w["status"], fd, w["status"])
        return self._ok(fd, 0)

    def msiDataObjUnlink(self, inp: str, status: int = 0) -> Dict[str, Any]:
        path = str(inp)
        if "objPath=" in path:
            parts = dict(p.split("=", 1) for p in path.split("++++") if "=" in p)
            path = parts.get("objPath", path)
        r = self._msi_rpc("unlink_object", {"path": path})
        if r["status"] != 0:
            return self._err(r["status"], inp, r["status"])
        return self._ok(inp, 0)

    def msiDataObjRename(self, src: str, dst: str, obj_type: Any = 0, status: int = 0) -> Dict[str, Any]:
        r = self._msi_rpc("rename", {"src": str(src), "dst": str(dst)})
        if r["status"] != 0:
            return self._err(r["status"], src, dst, obj_type, r["status"])
        return self._ok(src, dst, obj_type, 0)

    def msiDataObjCopy(self, src: str, dst: str, opts: str = "", status: int = 0) -> Dict[str, Any]:
        # rods-ctrl streams the copy between movers; no data passes through the rule engine.
        # No read timeout: a multi-GiB copy only answers when it is done.
        w = self._msi_rpc("copy_object", {"src": str(src), "dst": str(dst), "opts": str(opts)}, timeout=None)
        if w["status"] != 0:
            return self._err(w["status"], src, dst, opts, w["status"])
        return self._ok(src, dst, opts, 0)

    def msiDataObjChksum(self, path: str, opts: str = "", out_chksum: str = "") -> Dict[str, Any]:
        force = "forceChksum" in str(opts)
        r = self._msi_rpc("chksum_object", {"path": str(path), "force": force}, timeout=None)
        if r["status"] != 0:
            return self._err(r["status"], path, opts, "")
        return self._ok(path, opts, r["data"].get("checksum", ""))

    def msiSleep(self, secs: Any = 0, micros: Any = 0) -> Dict[str, Any]:
        time.sleep(max(0.0, float(str(secs) or 0) + float(str(micros) or 0) / 1e6))
        return self._ok(secs, micros)

    def msiDataObjRepl(self, path: str, opts: str = "", status: int = 0) -> Dict[str, Any]:
        return self._ok(path, opts, 0)

    def msi_touch(self, json_inp: str) -> Dict[str, Any]:
        return self._ok(json_inp)

    # --- AVU Metadata ---
    def _fire_pre_avu_pep(
        self, action: str, obj_type: str, target: str, attr: str, val: str, unit: str = ""
    ) -> Optional[int]:
        if self._pep_depth >= 4:
            return None
        fn = self._py_rules.get("py_acPreProcForModifyAVUMetadata")
        if fn is None:
            return None
        self._pep_depth += 1
        try:
            denied = run_policy(
                f"pre-AVU PEP ({attr} on {target})", fn,
                [str(action), str(obj_type), str(target), str(attr), str(val), str(unit)], self, self._rei,
            )
            return denied[0] if denied else None
        finally:
            self._pep_depth -= 1

    def _fire_post_avu_pep(
        self, action: str, obj_type: str, target: str, attr: str, val: str, unit: str = ""
    ) -> None:
        if self._pep_depth >= 4:
            return
        fn = self._py_rules.get("py_acPostProcForModifyAVUMetadata")
        if fn is None:
            return
        self._pep_depth += 1
        try:
            fn([str(action), str(obj_type), str(target), str(attr), str(val), str(unit)], self, self._rei)
        except Exception as e:  # noqa: BLE001 - like iRODS, a failing post-PEP does not undo the change
            sys.stderr.write(f"[rods-rule-engine] post-AVU PEP error ({attr} on {target}): {e}\n")
            traceback.print_exc()
        finally:
            self._pep_depth -= 1

    def msiModAVUMetadata(
        self, obj_type: str, target: str, action: str, attr: str, val: str, unit: str = ""
    ) -> Dict[str, Any]:
        err_code = self._fire_pre_avu_pep(action, obj_type, target, attr, val, unit)
        if err_code is not None:
            return self._err(err_code, obj_type, target, action, attr, val, unit)
        r = self._msi_rpc(
            "mod_avu",
            {
                "action": str(action),
                "obj_type": str(obj_type),
                "target": str(target),
                "attr": str(attr),
                "val": str(val),
                "unit": str(unit),
            },
        )
        if r["status"] != 0:
            return self._err(r["status"], obj_type, target, action, attr, val, unit)
        self._fire_post_avu_pep(action, obj_type, target, attr, val, unit)
        return self._ok(obj_type, target, action, attr, val, unit)

    def msiSetKeyValuePairsToObj(self, kvp: Any, target: str, obj_type: str) -> Dict[str, Any]:
        pairs = kvp.as_dict() if isinstance(kvp, irods_types.KeyValPair) else {}
        for k, v in pairs.items():
            err_code = self._fire_pre_avu_pep("set", obj_type, target, k, v, "")
            if err_code is not None:
                return self._err(err_code, kvp, target, obj_type)
            self._msi_rpc("mod_avu", {"action": "set", "obj_type": obj_type, "target": target, "attr": k, "val": v, "unit": ""})
            self._fire_post_avu_pep("set", obj_type, target, k, v, "")
        return self._ok(kvp, target, obj_type)

    def msiAssociateKeyValuePairsToObj(self, kvp: Any, target: str, obj_type: str) -> Dict[str, Any]:
        pairs = kvp.as_dict() if isinstance(kvp, irods_types.KeyValPair) else {}
        for k, v in pairs.items():
            err_code = self._fire_pre_avu_pep("add", obj_type, target, k, v, "")
            if err_code is not None:
                return self._err(err_code, kvp, target, obj_type)
            self._msi_rpc("mod_avu", {"action": "add", "obj_type": obj_type, "target": target, "attr": k, "val": v, "unit": ""})
            self._fire_post_avu_pep("add", obj_type, target, k, v, "")
        return self._ok(kvp, target, obj_type)

    def msiRemoveKeyValuePairsFromObj(self, kvp: Any, target: str, obj_type: str) -> Dict[str, Any]:
        pairs = kvp.as_dict() if isinstance(kvp, irods_types.KeyValPair) else {}
        for k, v in pairs.items():
            err_code = self._fire_pre_avu_pep("rm", obj_type, target, k, v, "")
            if err_code is not None:
                return self._err(err_code, kvp, target, obj_type)
            self._msi_rpc("mod_avu", {"action": "rm", "obj_type": obj_type, "target": target, "attr": k, "val": v, "unit": ""})
            self._fire_post_avu_pep("rm", obj_type, target, k, v, "")
        return self._ok(kvp, target, obj_type)

    def msi_atomic_apply_metadata_operations(self, json_inp: str, out_err: str = "") -> Dict[str, Any]:
        payload = json.loads(str(json_inp))
        r = self._msi_rpc("atomic_apply_metadata", payload)
        if r["status"] != 0:
            return self._err(r["status"], json_inp, json.dumps(r["data"]))
        return self._ok(json_inp, "")

    # --- Sudo Microservices (Yoda's acPreSudo* / acPostSudo* policies) ---
    #
    # Like the iRODS sudo microservice plugin: run the acPreSudo<Op> policy as the
    # calling user (a failure denies the action), perform the action as rodsadmin,
    # then run acPostSudo<Op>. Nested sudo calls from post policies go through the
    # same checks, exactly as on iRODS.
    _SUDO_DENIED = -1089000  # FAIL_ACTION_ENCOUNTERED_ERR, what `fail` yields on iRODS

    @staticmethod
    def _sudo_kvp(kvp: Any) -> Any:
        if isinstance(kvp, irods_types.KeyValPair):
            return kvp.as_dict()
        if isinstance(kvp, dict):
            return kvp
        return {}

    def _sudo_policy(self, phase: str, op: str, args: List[Any]) -> Optional[int]:
        name = f"ac{phase}Sudo{op}"
        if not self._irl.has_rule(name):
            return None
        try:
            self._irl.call_rule(name, list(args), self, self._rei)
            return None
        except IRLFail as f:
            sys.stderr.write(f"[rods-rule-engine] {name}{tuple(str(a) for a in args[:-1])} failed: {f}\n")
            if phase == "Post":
                return None
            return f.code if f.code not in (0, -1) else self._SUDO_DENIED
        except Exception as e:  # noqa: BLE001 - policy code may raise anything; Pre denies, Post is logged
            sys.stderr.write(f"[rods-rule-engine] {name} error: {e}\n")
            traceback.print_exc()
            return None if phase == "Post" else self._SUDO_DENIED

    def _sudo(self, op: str, policy_args: List[Any], action: Any, ret_args: Tuple[Any, ...]) -> Dict[str, Any]:
        code = self._sudo_policy("Pre", op, policy_args)
        if code is not None:
            return self._err(code, *ret_args)
        self._elevated += 1
        try:
            status = action()
        finally:
            self._elevated -= 1
        if status:
            return self._err(status, *ret_args)
        self._sudo_policy("Post", op, policy_args)
        return self._ok(*ret_args)

    def _rpc_status(self, op: str, params: Dict[str, Any]) -> int:
        return int(self._msi_rpc(op, params, as_admin=True).get("status", 0) or 0)

    def msiSudoObjAclSet(
        self, recursive: str, access: str, user: str, path: str, policy_kvp: Any = ""
    ) -> Dict[str, Any]:
        kv = self._sudo_kvp(policy_kvp)

        def act() -> int:
            return self._rpc_status(
                "set_acl",
                {
                    "path": str(path),
                    "principal": str(user).split("#", 1)[0],
                    "permission": str(access),
                    "recursive": str(recursive) == "recursive",
                },
            )

        return self._sudo(
            "ObjAclSet", [str(recursive), str(access), str(user), str(path), kv], act,
            (recursive, access, user, path, policy_kvp),
        )

    def _sudo_meta(
        self, op: str, action: str, target: str, obj_type: str, wildcards: Optional[str],
        attr: str, val: str, unit: str, policy_kvp: Any, ret_args: Tuple[Any, ...],
    ) -> Dict[str, Any]:
        kv = self._sudo_kvp(policy_kvp)
        pargs: List[Any] = [str(target), str(obj_type)]
        if wildcards is not None:
            pargs.append(str(wildcards))
        pargs += [str(attr), str(val), str(unit), kv]

        def act() -> int:
            st = self._rpc_status(
                "mod_avu",
                {"action": action, "obj_type": str(obj_type), "target": str(target),
                 "attr": str(attr), "val": str(val), "unit": str(unit)},
            )
            if st == 0:
                self._fire_post_avu_pep(action, obj_type, target, attr, val, unit)
            return st

        return self._sudo(op, pargs, act, ret_args)

    def msiSudoObjMetaAdd(
        self, target: str, obj_type: str, attr: str, val: str, unit: str = "", policy_kvp: Any = ""
    ) -> Dict[str, Any]:
        return self._sudo_meta("ObjMetaAdd", "add", target, obj_type, None, attr, val, unit, policy_kvp,
                               (target, obj_type, attr, val, unit, policy_kvp))

    def msiSudoObjMetaSet(
        self, target: str, obj_type: str, attr: str, val: str, unit: str = "", policy_kvp: Any = ""
    ) -> Dict[str, Any]:
        return self._sudo_meta("ObjMetaSet", "set", target, obj_type, None, attr, val, unit, policy_kvp,
                               (target, obj_type, attr, val, unit, policy_kvp))

    def msiSudoObjMetaRemove(self, *args: Any) -> Dict[str, Any]:
        # (target, obj_type, wildcards, attr, val, unit, policy_kvp), as defined by
        # the sudo plugin; the 6-argument form without wildcards is accepted too.
        a = list(args) + [""] * (7 - len(args))
        if len(args) >= 7:
            target, obj_type, wildcards, attr, val, unit, kvp = a[:7]
        else:
            target, obj_type, attr, val, unit, kvp = a[:6]
            wildcards = ""
        return self._sudo_meta("ObjMetaRemove", "rm", target, obj_type, str(wildcards), attr, val, unit, kvp, tuple(args))

    def delayExec(self, delay_spec: str, rule_body: str, recovery: str = "") -> Dict[str, Any]:
        r = self._msi_rpc(
            "delay_exec",
            {"delay_spec": str(delay_spec), "rule_body": str(rule_body)},
            as_admin=False,
        )
        if r["status"] != 0:
            return self._err(r["status"], delay_spec, rule_body, recovery)
        return self._ok(delay_spec, rule_body, recovery)

    def msiGetValByKey(self, kvp: Any, key: str, out_val: str = "") -> Dict[str, Any]:
        k = str(key)
        val = ""
        if isinstance(kvp, irods_types.KeyValPair):
            val = str(kvp.as_dict().get(k, ""))
        elif isinstance(kvp, dict):
            val = str(kvp.get(k, ""))
        return self._ok(kvp, key, val)

    def applyAllRules(self, rule_text: str, *rest: Any) -> Dict[str, Any]:
        try:
            self._irl.exec_text(str(rule_text), self, self._rei)
        except RULE_ERRORS as e:
            # The hooks applyAllRules runs are optional: their failures are ignored.
            sys.stderr.write(f"[rods-rule-engine] applyAllRules: {e}\n")
        return self._ok(rule_text, *rest)

    # --- GenQuery MSI family (uuGroupPolicyChecks.r, uuGroupPolicies.r, uuFunctions.r) ---
    def msiMakeGenQuery(self, select_str: str, cond_str: str, genq_in: Any = None) -> Dict[str, Any]:
        cols = [c.strip() for c in str(select_str).split(",") if c.strip()]
        conds: List[List[str]] = []
        raw_cond = str(cond_str).strip()
        if raw_cond:
            for part in re.split(r"\s+AND\s+", raw_cond, flags=re.IGNORECASE):
                m = re.match(r"^\s*([A-Za-z0-9_]+)\s+(.+?)\s*$", part)
                if m:
                    conds.append([m.group(1), m.group(2)])
        spec = {"cols": cols, "selects": [[c, 0] for c in cols], "conditions": conds}
        return self._ok(select_str, cond_str, spec)

    def msiAddSelectFieldToGenQuery(self, col: str, func: str = "", genq_in: Any = None) -> Dict[str, Any]:
        spec = dict(genq_in) if isinstance(genq_in, dict) else {"cols": [], "selects": [], "conditions": []}
        # iRODS select options: MIN=2, MAX=3, SUM=4, AVG=5, COUNT=6
        option = {"min": 2, "max": 3, "sum": 4, "avg": 5, "count": 6}.get(str(func or "").strip().lower(), 0)
        c = str(col).strip()
        spec["cols"] = list(spec.get("cols", [])) + [c]
        spec["selects"] = list(spec.get("selects", [])) + [[c, option]]
        return self._ok(col, func, spec)

    def msiAddConditionToGenQuery(self, col: str, op: str, val: str, genq_in: Any) -> Dict[str, Any]:
        spec = dict(genq_in) if isinstance(genq_in, dict) else {"cols": [], "selects": [], "conditions": []}
        conds = list(spec.get("conditions", []))
        v_esc = str(val).replace("'", "''")
        conds.append([str(col).strip(), f"{str(op).strip()} '{v_esc}'"])
        spec["conditions"] = conds
        return self._ok(col, op, val, spec)

    def msiExecGenQuery(self, genq_in: Any, genq_out: Any = None) -> Dict[str, Any]:
        spec = genq_in if isinstance(genq_in, dict) else {}
        selects = spec.get("selects", [])
        cols = spec.get("cols", [s[0] for s in selects])
        conds = spec.get("conditions", [])
        rows, _ = self._exec_genquery1(selects=selects, conditions=conds, max_rows=10000)
        out = {"cols": cols, "rows": rows, "continue_inx": 0}
        return self._ok(genq_in, out)

    def msiGetContInxFromGenQueryOut(self, genq_out: Any, cont_inx: Any = 0) -> Dict[str, Any]:
        inx = int(genq_out.get("continue_inx", 0)) if isinstance(genq_out, dict) else 0
        return self._ok(genq_out, inx)

    def msiGetMoreRows(self, genq_in: Any, genq_out: Any, cont_inx: Any = 0) -> Dict[str, Any]:
        return self._ok(genq_in, genq_out, 0)

    def msiCloseGenQuery(self, genq_in: Any, genq_out: Any) -> Dict[str, Any]:
        return self._ok(genq_in, genq_out)

    # --- JSON array MSI (uuDatarequests.r) ---
    def msi_json_arrayops(self, json_str: str, val: Any, ops: str, size: Any = 0) -> Dict[str, Any]:
        try:
            arr = json.loads(str(json_str)) if str(json_str).strip() else []
            if not isinstance(arr, list):
                arr = [arr]
        except ValueError:
            arr = []
        op = str(ops).lower()
        out_val = val
        out_size = len(arr)
        if op == "add":
            arr.append(str(val))
            out_size = len(arr)
        elif op == "rm":
            arr = [x for x in arr if str(x) != str(val)]
            out_size = len(arr)
        elif op == "get":
            idx = int(size) if str(size).lstrip("-").isdigit() else 0
            out_val = arr[idx] if 0 <= idx < len(arr) else ""
        elif op == "find":
            out_size = next((i for i, x in enumerate(arr) if str(x) == str(val)), -1)
        elif op == "size":
            out_size = len(arr)
        return self._ok(json.dumps(arr), out_val, ops, out_size)

    # --- Admin collection helpers (uuPolicies.r) ---
    def acCreateCollByAdmin(self, parent: str, child: str) -> Dict[str, Any]:
        if not self._privileged():
            return self._err(CAT_INSUFFICIENT_PRIVILEGE_LEVEL, parent, child)
        path = f"{str(parent).rstrip('/')}/{str(child).lstrip('/')}"
        self._msi_rpc("coll_create", {"path": path, "recursive": True}, as_admin=True)
        # msiCreateCollByAdmin registers the collection with the child user as its
        # owner (that is how a user or group comes to own its home collection).
        self._msi_rpc(
            "set_acl",
            {"path": path, "principal": str(child), "permission": "own", "recursive": False},
            as_admin=True,
        )
        return self._ok(parent, child)

    def acDeleteCollByAdminIfPresent(self, parent: str, child: str) -> Dict[str, Any]:
        if not self._privileged():
            return self._err(CAT_INSUFFICIENT_PRIVILEGE_LEVEL, parent, child)
        path = f"{str(parent).rstrip('/')}/{str(child).lstrip('/')}"
        self._msi_rpc("rm_coll", {"path": path, "recursive": True}, as_admin=True)
        return self._ok(parent, child)

    # --- External command MSIs (uuGroup.r, iiVault.r, uuDatarequests.r, uuTapeArchive.r) ---
    def msiExecCmd(
        self,
        cmd: str,
        args: str = "",
        host: str = "",
        hint: str = "",
        use_vault: Any = 0,
        out: Any = None,
    ) -> Dict[str, Any]:
        # Strictly allow only basenames inside the configured msiExecCmd_bin directory
        cmd_name = os.path.basename(str(cmd).strip())
        if not cmd_name or cmd_name != str(cmd).strip():
            return self._err(-1, cmd, args, host, hint, use_vault, {"stdout": "", "stderr": "invalid command name", "returncode": -1})
        bin_dirs = [
            os.environ.get("RODS_EXEC_CMD_BIN", "/opt/irods-ng/msiExecCmd_bin"),
            "/var/lib/irods/msiExecCmd_bin",
        ]
        script_path = next((os.path.join(d, cmd_name) for d in bin_dirs if os.path.isfile(os.path.join(d, cmd_name))), None)
        if not script_path:
            res_out = {"stdout": "", "stderr": f"msiExecCmd: {cmd_name} not found", "returncode": 127}
            return self._err(-1, cmd, args, host, hint, use_vault, res_out)
        argv = [script_path] + (shlex.split(str(args)) if str(args).strip() else [])
        # hintPath + addPathToArgv=1: iRODS puts the physical path of the hintPath
        # object in front of the arguments (securecopy.sh copies that file). Replicas
        # live behind a mover here, so the script gets a local copy instead.
        tmp_path = None
        if str(hint).strip() and str(use_vault).strip() not in ("", "0"):
            r = self._msi_rpc("read_object", {"path": str(hint), "offset": 0, "length": 0})
            if r["status"] != 0:
                res_out = {"stdout": "", "stderr": f"msiExecCmd: cannot read {hint}", "returncode": -1}
                return self._err(r["status"], cmd, args, host, hint, use_vault, res_out)
            size = int(r["data"].get("size", 0))
            fd, tmp_path = tempfile.mkstemp(prefix="msiExecCmd-", suffix="-" + os.path.basename(str(hint)))
            with os.fdopen(fd, "wb") as f:
                off = 0
                while off < size:
                    piece = self._read_range(str(hint), off, min(self._READ_RPC_MAX, size - off))
                    if not piece:
                        res_out = {"stdout": "", "stderr": f"msiExecCmd: cannot read {hint}", "returncode": -1}
                        with contextlib.suppress(OSError):
                            os.unlink(tmp_path)
                        return self._err(-154000, cmd, args, host, hint, use_vault, res_out)
                    f.write(piece)
                    off += len(piece)
            argv.insert(1, tmp_path)
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)
            res_out = {"stdout": proc.stdout, "stderr": proc.stderr, "returncode": proc.returncode}
            if proc.returncode != 0:
                return self._err(proc.returncode, cmd, args, host, hint, use_vault, res_out)
            return self._ok(cmd, args, host, hint, use_vault, res_out)
        except (OSError, subprocess.SubprocessError) as exc:
            # The script could not be started, or ran past the timeout.
            res_out = {"stdout": "", "stderr": str(exc), "returncode": -1}
            return self._err(-1, cmd, args, host, hint, use_vault, res_out)
        finally:
            if tmp_path:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)

    def msiGetStdoutInExecCmdOut(self, exec_out: Any, stdout: str = "") -> Dict[str, Any]:
        val = str(exec_out.get("stdout", "")) if isinstance(exec_out, dict) else ""
        return self._ok(exec_out, val)

    def msiGetStderrInExecCmdOut(self, exec_out: Any, stderr: str = "") -> Dict[str, Any]:
        val = str(exec_out.get("stderr", "")) if isinstance(exec_out, dict) else ""
        return self._ok(exec_out, val)

    def _zone(self) -> str:
        cu = getattr(getattr(self._rei, "rsComm", None), "clientUser", None)
        return getattr(cu, "rodsZone", "tempZone") or "tempZone"

    def msiSudoGroupAdd(
        self,
        group_name: str,
        initial_attr: str = "",
        initial_val: str = "",
        initial_unit: str = "",
        policy_kvp: Any = "",
    ) -> Dict[str, Any]:
        gname = str(group_name)
        kv = self._sudo_kvp(policy_kvp)

        def act() -> int:
            st = self._rpc_status("sudo_group_add", {"group_name": gname})
            if st:
                return st
            # iRODS creates /<zone>/home/<group> with the group as owner.
            self._rpc_status(
                "set_acl",
                {"path": f"/{self._zone()}/home/{gname}", "principal": gname, "permission": "own", "recursive": False},
            )
            self._create_user_zone_collections(gname)
            if initial_attr and initial_val:
                return self._rpc_status(
                    "mod_avu",
                    {"action": "add", "obj_type": "-u", "target": gname, "attr": str(initial_attr),
                     "val": str(initial_val), "unit": str(initial_unit)},
                )
            return 0

        return self._sudo(
            "GroupAdd", [gname, str(initial_attr), str(initial_val), str(initial_unit), kv], act,
            (group_name, initial_attr, initial_val, initial_unit, policy_kvp),
        )

    def _coll_is_empty(self, path: str) -> bool:
        p = str(path).rstrip("/").replace("'", "''")
        subs, _ = self._exec_genquery1(selects=[["COLL_ID", 0]], conditions=[["COLL_PARENT_NAME", f"= '{p}'"]],
                                       max_rows=1, as_admin=True)
        objs, _ = self._exec_genquery1(selects=[["DATA_ID", 0]], conditions=[["COLL_NAME", f"= '{p}'"]],
                                       max_rows=1, as_admin=True)
        return not subs and not objs

    def msiSudoGroupRemove(self, group_name: str, policy_kvp: Any = "") -> Dict[str, Any]:
        gname = str(group_name)

        def act() -> int:
            st = self._rpc_status("sudo_group_remove", {"group_name": gname})
            if st:
                return st
            # Like `iadmin rmgroup`: drop the group's (empty) home and trash collections.
            for coll in (f"/{self._zone()}/home/{gname}", f"/{self._zone()}/trash/home/{gname}"):
                try:
                    if self._msi_rpc("obj_stat", {"path": coll}, as_admin=True)["status"] == 0 and self._coll_is_empty(coll):
                        self._msi_rpc("rm_coll", {"path": coll}, as_admin=True)
                except RuntimeError as e:
                    sys.stderr.write(f"[rods-rule-engine] cleanup of {coll} failed: {e}\n")
            return 0

        return self._sudo("GroupRemove", [gname, self._sudo_kvp(policy_kvp)], act, (group_name, policy_kvp))

    def _create_user_zone_collections(self, name: str) -> None:
        """Run the acCreateUserZoneCollections policy for a new user/group, as iRODS does
        on mkuser/mkgroup (Yoda: home + trash, inherit, revision store for research-*)."""
        if not self._irl.has_rule("acCreateUserZoneCollections"):
            return
        prev = getattr(self._rei, "other_user_name", None)
        try:
            self._rei.other_user_name = name
            self._irl.call_rule("acCreateUserZoneCollections", [], self, self._rei)
        except Exception as e:  # noqa: BLE001 - like iRODS, a failing policy does not undo mkgroup
            sys.stderr.write(f"[rods-rule-engine] acCreateUserZoneCollections({name}) failed: {e}\n")
        finally:
            self._rei.other_user_name = prev

    def msiSudoGroupMemberAdd(self, group_name: str, user_name: str, policy_kvp: Any = "") -> Dict[str, Any]:
        uname = str(user_name).split("#", 1)[0]
        return self._sudo(
            "GroupMemberAdd", [str(group_name), str(user_name), self._sudo_kvp(policy_kvp)],
            lambda: self._rpc_status("sudo_group_member_add", {"group_name": str(group_name), "user_name": uname}),
            (group_name, user_name, policy_kvp),
        )

    def msiSudoGroupMemberRemove(self, group_name: str, user_name: str, policy_kvp: Any = "") -> Dict[str, Any]:
        uname = str(user_name).split("#", 1)[0]
        return self._sudo(
            "GroupMemberRemove", [str(group_name), str(user_name), self._sudo_kvp(policy_kvp)],
            lambda: self._rpc_status("sudo_group_member_remove", {"group_name": str(group_name), "user_name": uname}),
            (group_name, user_name, policy_kvp),
        )

    def msiSudoUserAdd(
        self,
        user_name: str,
        initial_attr: str = "",
        initial_val: str = "",
        initial_unit: str = "",
        policy_kvp: Any = "",
    ) -> Dict[str, Any]:
        uname = str(user_name).split("#", 1)[0]

        def act() -> int:
            st = self._rpc_status("sudo_user_add", {"user_name": uname})
            if st == 0:
                self._create_user_zone_collections(uname)
            if st == 0 and initial_attr and initial_val:
                st = self._rpc_status(
                    "mod_avu",
                    {"action": "add", "obj_type": "-u", "target": uname, "attr": str(initial_attr),
                     "val": str(initial_val), "unit": str(initial_unit)},
                )
            return st

        return self._sudo(
            "UserAdd", [str(user_name), str(initial_attr), str(initial_val), str(initial_unit), self._sudo_kvp(policy_kvp)],
            act, (user_name, initial_attr, initial_val, initial_unit, policy_kvp),
        )

    def msiSudoUserRemove(self, user_name: str, policy_kvp: Any = "") -> Dict[str, Any]:
        uname = str(user_name).split("#", 1)[0]
        return self._sudo(
            "UserRemove", [str(user_name), self._sudo_kvp(policy_kvp)],
            lambda: self._rpc_status("sudo_user_remove", {"user_name": uname}),
            (user_name, policy_kvp),
        )

    # --- UU Vault Microservices (delegated to rods-mover via rods-ctrl) ---
    def msi_stat_vault(self, resc_id: str, path: str, out_type: str = "", out_size: str = "") -> Dict[str, Any]:
        r = self._msi_rpc("vault_stat", {"path": str(path)}, as_admin=True)
        d = r.get("data", {})
        if not d.get("exists"):
            return self._ok(resc_id, path, "NOTEXIST", "0")
        t = "FILE" if d.get("is_file") else "DIR"
        return self._ok(resc_id, path, t, str(d.get("size", 0)))

    def msi_file_checksum(self, path: str, resc: str, out_chksum: str = "") -> Dict[str, Any]:
        r = self._msi_rpc("vault_checksum", {"path": str(path)}, as_admin=True)
        h = r.get("data", {}).get("sha256_hex", "")
        if h:
            chksum = "sha2:" + base64.b64encode(bytes.fromhex(h)).decode("ascii")
        else:
            chksum = ""
        return self._ok(path, resc, chksum)

    def msi_dir_list(self, path: str, out_json: str = "") -> Dict[str, Any]:
        r = self._msi_rpc("vault_dir_list", {"path": str(path)}, as_admin=True)
        return self._ok(path, json.dumps(r.get("data", {}).get("entries", [])))

    # --- Dynamic dispatch to loaded Stock Python rules & IRL (.r) rules ---
    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)

        # 1. Check loaded Python rules from stock yoda-ruleset
        if name in self._py_rules:
            fn = self._py_rules[name]

            def _call_py(*args: Any) -> Dict[str, Any]:
                rule_args = [
                    ("true" if a else "false") if isinstance(a, bool)
                    else (str(a) if not isinstance(a, (irods_types.BytesBuf, irods_types.KeyValPair)) else a)
                    for a in args
                ]
                fn(rule_args, self, self._rei)
                return self._ok(*rule_args)

            return _call_py

        # 2. Check loaded .r rules from stock yoda-ruleset
        if self._irl.has_rule(name):

            def _call_irl(*args: Any) -> Dict[str, Any]:
                ok, out = self._irl.call_rule(name, list(args), self, self._rei)
                if not ok:
                    return self._err(-1, *args)
                return self._ok(*out)

            return _call_irl

        raise AttributeError(f"Unknown rule or microservice: {name}")


def _rule_input_params(pairs: List[Any]) -> Dict[str, Any]:
    """INPUT parameters of an executed rule. irule sends `*x="abc"` with the quotes."""
    out: Dict[str, Any] = {}
    for pair in pairs:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            continue
        name, val = str(pair[0]), str(pair[1])
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
            val = val[1:-1]
        out[name] = val
    return out


def _import_ruleset_module(mod_name: str) -> Any:
    """Import one module of the ruleset, or None if it does not import. Like the iRODS
    Python rule engine, a module that fails (missing dependency, bad configuration)
    is skipped and the rest of the ruleset still loads."""
    try:
        return importlib.import_module(mod_name)
    except Exception as e:  # noqa: BLE001 - ruleset modules may raise anything at import time
        print(f"[rods-rule-engine] Note: module '{mod_name}' skipped ({e})", flush=True)
        return None


def load_stock_yoda_ruleset(ruleset_dir: str) -> Tuple[Dict[str, Any], IRLEngine]:
    ruleset_dir = os.path.abspath(ruleset_dir)
    util_dir = os.path.join(ruleset_dir, "util")
    for p in (ruleset_dir, util_dir):
        if p not in sys.path:
            sys.path.insert(0, p)

    # Load all .r rules from stock yoda-ruleset
    irl_engine = IRLEngine()
    n_irl = irl_engine.load_directory(ruleset_dir)
    print(f"[rods-rule-engine] Loaded {n_irl} IRL (.r) rule definitions from {ruleset_dir}", flush=True)

    # Import stock yoda-ruleset Python modules (same list as __init__.py)
    py_rules: Dict[str, Any] = {}
    module_names = [
        "admin", "arb", "browse", "checksums", "datacite", "deposit", "epic",
        "folder", "groups", "groups_import", "json_datacite", "json_landing_page",
        "mail", "meta", "meta_form", "notifications", "policies",
        "policies_datamanager", "policies_datapackage_status", "policies_folder_status",
        "provenance", "publication", "replication", "research", "revisions",
        "schema", "schema_transformation", "schema_transformations", "settings",
        "sram", "stats", "vault", "vault_archive", "vault_deaccession",
    ]
    # Prefer the ruleset's own list: __init__.py is what iRODS' Python rule engine plugin
    # imports (`from <module> import *` lines), plus the modules above that it loads
    # conditionally.
    try:
        with open(os.path.join(ruleset_dir, "__init__.py")) as f:
            from_init = re.findall(r"^from\s+([A-Za-z_][A-Za-z0-9_]*)\s+import\s+\*", f.read(), re.M)
        module_names = from_init + [m for m in module_names if m not in from_init]
    except OSError:
        pass
    loaded_mods = 0
    for mod_name in module_names:
        mod = _import_ruleset_module(mod_name)
        if mod is None:
            continue
        loaded_mods += 1
        for attr_name in dir(mod):
            if attr_name.startswith("_"):
                continue
            obj = getattr(mod, attr_name)
            if callable(obj):
                py_rules[attr_name] = obj

    # Also register util/api.py's registered API functions (e.g. stage_multipart_request_*)
    yoda_api = _import_ruleset_module("api")
    if yoda_api is not None:
        for k, v in getattr(yoda_api, "_api_functions", {}).items():
            py_rules.setdefault(k, v)

    print(
        f"[rods-rule-engine] Loaded {loaded_mods} Python modules ({len(py_rules)} callable rules/APIs)",
        flush=True,
    )
    return py_rules, irl_engine


def _discover_peps(py_rules: Dict[str, Any], irl_engine: IRLEngine) -> Tuple[List[str], str]:
    """Return sorted list of registered PEP hook names (pep_*, py_ac*, ac*) and version hash."""
    names = set()
    for k in py_rules:
        if k.startswith("pep_") or k.startswith("py_ac") or (k.startswith("ac") and len(k) > 2 and k[2].isupper()):
            names.add(k)
    for k in irl_engine.rules:
        if k.startswith("pep_") or (k.startswith("ac") and len(k) > 2 and k[2].isupper()):
            names.add(k)
    sorted_names = sorted(names)
    digest = hashlib.sha256(",".join(sorted_names).encode("utf-8")).hexdigest()[:16]
    return sorted_names, digest


_INTERNAL_SECRET: str = ""


def _load_secret_file(path: str) -> str:
    st = os.stat(path)
    mode = st.st_mode & 0o777
    if (mode & 0o077) != 0:
        raise RuntimeError(
            f"secret file {path} has insecure permissions {mode:04o}; expected 0600 or 0400"
        )
    with open(path, "r", encoding="utf-8") as f:
        return f.read().rstrip("\r\n")


def _resolve_internal_secret(file_arg: Optional[str]) -> str:
    # 1. Explicit --internal-secret-file / RODS_INTERNAL_SECRET_FILE
    if file_arg:
        return _load_secret_file(file_arg)
    # 2. systemd LoadCredential= ($CREDENTIALS_DIRECTORY/internal_secret)
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY", "")
    if cred_dir:
        cand = os.path.join(cred_dir, "internal_secret")
        if os.path.isfile(cand):
            return _load_secret_file(cand)
    # 3. Docker / K8s secret volume
    if os.path.isfile("/run/secrets/internal_secret"):
        return _load_secret_file("/run/secrets/internal_secret")
    # Secrets are never read from the environment; fail loudly on the legacy variable.
    if os.environ.pop("RODS_INTERNAL_SECRET", ""):
        raise RuntimeError(
            "RODS_INTERNAL_SECRET is not supported (no secrets in environment variables); "
            "use --internal-secret-file, $CREDENTIALS_DIRECTORY/internal_secret, "
            "/run/secrets/internal_secret, or UDS SO_PEERCRED"
        )
    return ""


def make_handler(
    ctrl_url: str,
    py_rules: Dict[str, Any],
    irl_engine: IRLEngine,
    registered_peps: List[str],
    pep_version: str,
) -> type:
    """The HTTP request handler class serving /healthz, /v1/peps, /v1/exec_rule and /v1/exec_pep."""

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *a: Any) -> None:
            pass

        def _send_json(self, code: int, obj: Any) -> None:
            body = _json_dumps(obj)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, {
                    "status": "ok",
                    "py_rules": len(py_rules),
                    "irl_rules": len(irl_engine.rules),
                    "peps": len(registered_peps),
                })
                return
            if self.path == "/v1/peps":
                self._send_json(200, {"peps": registered_peps, "version": pep_version})
                return
            self._send_json(404, {"error": "not found"})

        def _handle_exec_pep(self, req: Dict[str, Any]) -> None:
            pep_name = str(req.get("pep", ""))
            fn = py_rules.get(pep_name)
            if fn is None:
                self._send_json(200, {"allowed": True, "code": 0, "reason": ""})
                return

            rei = _make_rei(
                client_user=req.get("client_user", "rods"),
                client_zone=req.get("client_zone", "tempZone"),
                proxy_user=req.get("proxy_user", req.get("client_user", "rods")),
                proxy_zone=req.get("proxy_zone", req.get("client_zone", "tempZone")),
                is_admin=bool(req.get("is_admin", False)),
            )
            rei._collection = {"name": str(req.get("coll_path") or req.get("obj_path") or "")}
            rei._data_object = {
                "object_path": str(req.get("obj_path", "")),
                "write_flag": int(req.get("write_flag", 0)),
                "data_size": int(req.get("data_size", 0)),
                "resc_name": str(req.get("resc_name", "")),
            }
            rei._operation_type = int(req.get("opr_type", 0))

            cb = Callback(
                ctrl_url=ctrl_url,
                session_token=req.get("session_token", ""),
                rei=rei,
                py_rules=py_rules,
                irl_engine=irl_engine,
                pep_depth=int(req.get("pep_depth", 1)),
            )
            rule_args = build_pep_rule_args(pep_name, req, rei)
            denied = run_policy(pep_name, fn, rule_args, cb, rei)
            if denied is None:
                self._send_json(200, {"allowed": True, "code": 0, "reason": ""})
            else:
                self._send_json(200, {"allowed": False, "code": denied[0], "reason": denied[1]})

        def do_POST(self) -> None:
            if self.path not in ("/v1/exec_rule", "/v1/exec_pep"):
                self._send_json(404, {"error": "not found"})
                return
            clen = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(clen)
            try:
                req = _json_loads(raw)
                if self.path == "/v1/exec_pep":
                    self._handle_exec_pep(req)
                    return
                rei = _make_rei(
                    client_user=req.get("client_user", "rods"),
                    client_zone=req.get("client_zone", "tempZone"),
                    proxy_user=req.get("proxy_user", req.get("client_user", "rods")),
                    proxy_zone=req.get("proxy_zone", req.get("client_zone", "tempZone")),
                    is_admin=bool(req.get("is_admin", False)),
                )
                cb = Callback(
                    ctrl_url=ctrl_url,
                    session_token=req.get("session_token", ""),
                    rei=rei,
                    py_rules=py_rules,
                    irl_engine=irl_engine,
                )
                status = irl_engine.exec_text(
                    req.get("rule_text", ""), cb, rei, params=_rule_input_params(req.get("params") or [])
                )
                self._send_json(
                    200,
                    {
                        "status": status,
                        "stdout": "".join(cb.stdout_parts),
                        "stderr": "".join(cb.stderr_parts),
                    },
                )
            except Exception as e:  # noqa: BLE001 - every request gets an answer, whatever went wrong
                tb = traceback.format_exc()
                sys.stderr.write(f"[rods-rule-engine] rule error: {e}\n{tb}\n")
                self._send_json(
                    200,
                    {
                        "status": RULE_ENGINE_ERROR,
                        "stdout": "",
                        "stderr": str(e),
                    },
                )

    return Handler


def main() -> int:
    global _INTERNAL_SECRET
    ap = argparse.ArgumentParser(description="Stock Yoda Rule Engine daemon for rods-ng")
    ap.add_argument("--bind", default=os.environ.get("RODS_RULE_ENGINE_BIND", "127.0.0.1:8090"))
    ap.add_argument("--ctrl-url", default=os.environ.get("RODS_CTRL_URL", "http://127.0.0.1:8080"))
    ap.add_argument("--ruleset-dir", default=os.environ.get("YODA_RULESET_DIR", "/etc/irods/yoda-ruleset"))
    ap.add_argument("--internal-secret-file", default=os.environ.get("RODS_INTERNAL_SECRET_FILE"))
    ap.add_argument(
        "--workers",
        type=int,
        default=int(os.environ.get("RODS_RULE_ENGINE_WORKERS", "1")),
        help="Number of pre-forked worker processes (default: 1; >1 scales across CPU cores)",
    )
    args = ap.parse_args()

    # Load and scrub internal secret BEFORE importing any ruleset modules
    _INTERNAL_SECRET = _resolve_internal_secret(args.internal_secret_file)
    os.environ.pop("RODS_INTERNAL_SECRET", None)

    ctrl_url_effective = args.ctrl_url
    if ctrl_url_effective.startswith("unix://"):
        _HTTP.configure_uds(ctrl_url_effective[len("unix://"):])
        ctrl_url_effective = "http+unix://localhost"
    args.ctrl_url = ctrl_url_effective

    py_rules, irl_engine = load_stock_yoda_ruleset(args.ruleset_dir)
    registered_peps, pep_version = _discover_peps(py_rules, irl_engine)
    print(f"[rods-rule-engine] Registered {len(registered_peps)} PEP hooks (rev={pep_version})", flush=True)

    Handler = make_handler(args.ctrl_url, py_rules, irl_engine, registered_peps, pep_version)

    sock_path_to_clean: Optional[str] = None
    if args.bind.startswith("unix://"):
        sock_path = args.bind[len("unix://"):]
        sock_path_to_clean = sock_path
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        os.makedirs(os.path.dirname(sock_path) or ".", exist_ok=True)

        class _ThreadingUnixHTTPServer(socketserver.ThreadingUnixStreamServer):
            allow_reuse_address = True

            def server_bind(self) -> None:
                super().server_bind()
                self.server_name = "localhost"
                self.server_port = 0

        srv = _ThreadingUnixHTTPServer(sock_path, Handler)
        os.chmod(sock_path, 0o600)
        print(
            f"[rods-rule-engine] Listening on unix://{sock_path} (workers={args.workers}) -> ctrl {args.ctrl_url}",
            flush=True,
        )
    else:
        host, port_s = args.bind.rsplit(":", 1)
        port = int(port_s)
        srv = http.server.ThreadingHTTPServer((host, port), Handler)
        print(
            f"[rods-rule-engine] Listening on {host}:{port} (workers={args.workers}) -> ctrl {args.ctrl_url}",
            flush=True,
        )

    workers = max(1, int(args.workers))
    if workers > 1 and hasattr(os, "fork"):
        child_pids: List[int] = []
        for _ in range(workers):
            pid = os.fork()
            if pid == 0:
                _HTTP._local = threading.local()
                try:
                    srv.serve_forever()
                except KeyboardInterrupt:
                    pass
                os._exit(0)
            child_pids.append(pid)

        def _shutdown(_sig: int, _frame: Any) -> None:
            for cpid in child_pids:
                try:
                    os.kill(cpid, signal.SIGTERM)
                except OSError:
                    pass
            if sock_path_to_clean and os.path.exists(sock_path_to_clean):
                try:
                    os.unlink(sock_path_to_clean)
                except OSError:
                    pass
            sys.exit(0)

        signal.signal(signal.SIGTERM, _shutdown)
        signal.signal(signal.SIGINT, _shutdown)
        for cpid in child_pids:
            try:
                os.waitpid(cpid, 0)
            except InterruptedError:
                pass
    else:
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
