"""Clean-room irods_types shim for iRODS Python Rule Engine Plugin (PREP)."""
from __future__ import annotations


class BytesBuf:
    def __init__(self, buf: bytes | str = b"", buflen: int = 0) -> None:
        if isinstance(buf, str):
            buf = buf.encode("utf-8")
        self.buf = buf
        self.buflen = buflen or len(buf)

    def get_bytes(self) -> bytes:
        return self.buf[: self.buflen] if self.buflen else self.buf


class KeyValPair:
    def __init__(self, pairs: dict[str, str] | None = None) -> None:
        self._pairs: dict[str, str] = dict(pairs or {})

    @property
    def len(self) -> int:
        return len(self._pairs)

    @property
    def key(self) -> list[str]:
        return list(self._pairs.keys())

    @property
    def value(self) -> list[str]:
        return list(self._pairs.values())

    def set(self, k: str, v: str) -> None:
        self._pairs[str(k)] = str(v)

    def as_dict(self) -> dict[str, str]:
        return dict(self._pairs)


class RodsObjStat:
    def __init__(self, data: dict | None = None) -> None:
        d = data or {}
        self.objSize = int(d.get("objSize", 0))
        self.objType = int(d.get("objType", 0))
        self.dataMode = int(d.get("dataMode", 0))
        self.dataId = str(d.get("dataId", ""))
        self.chksum = str(d.get("chksum", ""))
        self.ownerName = str(d.get("ownerName", ""))
        self.ownerZone = str(d.get("ownerZone", ""))
        self.createTime = str(d.get("createTime", "00000000000"))
        self.modifyTime = str(d.get("modifyTime", "00000000000"))


class InxIvalPair:
    def __init__(self) -> None:
        self.len = 0
        self.inx: list[int] = []
        self.value: list[int] = []


class InxValPair:
    def __init__(self) -> None:
        self.len = 0
        self.inx: list[int] = []
        self.value: list[str] = []


class GenQueryInp:
    def __init__(self) -> None:
        self.maxRows = 256
        self.continueInx = 0
        self.rowOffset = 0
        self.options = 0
        self.selectInp = InxIvalPair()
        self.sqlCondInp = InxValPair()


class ExecCmdOut:
    def __init__(self, stdout: bytes = b"", stderr: bytes = b"", status: int = 0) -> None:
        self.stdoutBuf = BytesBuf(stdout)
        self.stderrBuf = BytesBuf(stderr)
        self.status = status


class c_string(str):
    pass


class c_string_array(list):
    pass


class char_array(bytearray):
    pass


class int_array(list):
    pass
