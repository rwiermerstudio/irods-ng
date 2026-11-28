"""Lightweight __slots__ proxy objects for iRODS dynamic & static PEPs.

Avoids marshalling full C++ iRODS structs while presenting the exact
attribute interface expected by unmodified rulesets such as Yoda's policies.py.
"""
from __future__ import annotations

from typing import Any, Dict, List


class PepDenied(Exception):
    """Raised by Callback.msiOprDisallowed when a PEP denies an operation."""

    def __init__(self, code: int = -130000, reason: str = "Operation disallowed by policy") -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


class CondInputProxy:
    __slots__ = ("key", "value", "len")

    def __init__(self, cond: OptionalDict = None) -> None:
        items = list((cond or {}).items())
        self.key: List[str] = [str(k) for k, _ in items]
        self.value: List[str] = [str(v) for _, v in items]
        self.len: int = len(items)


class DataObjInpProxy:
    __slots__ = ("objPath", "createMode", "openFlags", "offset", "dataSize", "numThreads", "oprType", "condInput")

    def __init__(self, payload: Dict[str, Any]) -> None:
        self.objPath: str = str(payload.get("obj_path", ""))
        self.createMode: int = int(payload.get("create_mode", 0))
        self.openFlags: int = int(payload.get("open_flags", 0))
        self.offset: int = 0
        self.dataSize: int = int(payload.get("data_size", 0))
        self.numThreads: int = 0
        self.oprType: int = int(payload.get("opr_type", 0))
        self.condInput: CondInputProxy = CondInputProxy(payload.get("cond_input"))


class DataObjCopyInpProxy:
    __slots__ = ("srcDataObjInp", "destDataObjInp")

    def __init__(self, payload: Dict[str, Any]) -> None:
        self.srcDataObjInp = DataObjInpProxy({
            "obj_path": payload.get("obj_path", ""),
            "cond_input": payload.get("cond_input"),
        })
        self.destDataObjInp = DataObjInpProxy({
            "obj_path": payload.get("dst_path", ""),
            "cond_input": payload.get("cond_input"),
        })


class ModAclInpProxy:
    __slots__ = ("recursiveFlag", "accessLevel", "userName", "zone", "path")

    def __init__(self, payload: Dict[str, Any]) -> None:
        self.recursiveFlag: int = 1 if payload.get("recursive") else 0
        self.accessLevel: str = str(payload.get("access_level", ""))
        self.userName: str = str(payload.get("target_user", ""))
        self.zone: str = str(payload.get("target_zone", ""))
        self.path: str = str(payload.get("path", ""))


class PluginContextProxy:
    """Proxy for resource PEP `_ctx` argument exposing `_ctx.map()`."""

    __slots__ = ("_map",)

    def __init__(self, payload: Dict[str, Any]) -> None:
        self._map: Dict[str, str] = {
            "logical_path": str(payload.get("obj_path", "")),
            "physical_path": str(payload.get("physical_path", "")),
            "resc_hier": str(payload.get("resc_name", "")),
            "user_user_name": str(payload.get("client_user", "")),
            "user_rods_zone": str(payload.get("client_zone", "")),
            "data_size": str(payload.get("data_size", 0)),
        }

    def map(self) -> Dict[str, str]:
        return self._map


class BytesBufProxy:
    __slots__ = ("len", "buf")

    def __init__(self) -> None:
        self.len = 0
        self.buf = b""


OptionalDict = Dict[str, Any] | None


def build_pep_rule_args(pep_name: str, payload: Dict[str, Any], rei: Any) -> List[Any]:
    """Construct the positional `rule_args` list expected by a static or dynamic PEP."""
    rs_comm = rei.rsComm
    inst = str(payload.get("instance_name") or payload.get("resc_name") or "rods_ng")

    # Static ac* / py_ac* PEPs
    if pep_name in (
        "py_acPreprocForCollCreate", "acPreprocForCollCreate",
        "py_acPreprocForRmColl", "acPreprocForRmColl",
        "py_acPreprocForDataObjOpen", "acPreprocForDataObjOpen",
        "py_acDataDeletePolicy", "acDataDeletePolicy",
        "py_acPostProcForPut", "acPostProcForPut",
        "py_acPostProcForCopy", "acPostProcForCopy",
    ):
        return []

    if pep_name in (
        "py_acPreProcForObjRename", "acPreProcForObjRename",
        "py_acPostProcForObjRename", "acPostProcForObjRename",
    ):
        return [str(payload.get("obj_path", "")), str(payload.get("dst_path", ""))]

    if pep_name in (
        "py_acPreProcForModifyAVUMetadata", "acPreProcForModifyAVUMetadata",
        "py_acPostProcForModifyAVUMetadata", "acPostProcForModifyAVUMetadata",
    ):
        return [
            str(payload.get("option", "")),
            str(payload.get("target_type", "")),
            str(payload.get("obj_path", "")),
            str(payload.get("attr", "")),
            str(payload.get("val", "")),
            str(payload.get("unit", "")),
        ]

    # Dynamic API PEPs
    if pep_name == "pep_api_data_obj_put_pre":
        return [inst, rs_comm, DataObjInpProxy(payload), BytesBufProxy(), BytesBufProxy()]
    if pep_name in ("pep_api_data_obj_create_pre", "pep_api_data_obj_trim_pre", "pep_api_data_obj_truncate_pre"):
        return [inst, rs_comm, DataObjInpProxy(payload)]
    if pep_name == "pep_api_data_obj_create_and_stat_pre":
        return [inst, rs_comm, DataObjInpProxy(payload), BytesBufProxy()]
    if pep_name == "pep_api_data_obj_copy_pre":
        return [inst, rs_comm, DataObjCopyInpProxy(payload), BytesBufProxy()]
    if pep_name == "pep_api_mod_access_control_pre":
        return [inst, rs_comm, ModAclInpProxy(payload)]
    if pep_name == "pep_resource_modified_post":
        return [inst, PluginContextProxy(payload), ""]
    if pep_name in ("pep_api_auth_request_pre", "pep_api_authenticate_pre", "pep_api_authenticate_post"):
        return [inst, rs_comm, BytesBufProxy()]
    if pep_name == "pep_database_gen_query_pre":
        return [inst, PluginContextProxy(payload), BytesBufProxy(), BytesBufProxy()]

    # Generic fallback for custom PEPs
    return [inst, rs_comm, payload]
