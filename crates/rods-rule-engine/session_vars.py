"""Clean-room session_vars shim for iRODS Python Rule Engine Plugin (PREP)."""
from __future__ import annotations

from typing import Any


def get_map(rei: Any) -> dict[str, Any]:
    rs = getattr(rei, "rsComm", None)
    cu = getattr(rs, "clientUser", None)
    pu = getattr(rs, "proxyUser", None)
    client_user = getattr(cu, "userName", "rods")
    client_zone = getattr(cu, "rodsZone", "tempZone")
    proxy_user = getattr(pu, "userName", client_user)
    proxy_zone = getattr(pu, "rodsZone", client_zone)
    is_admin = getattr(rei, "_is_admin", False)
    auth_flag = 5 if is_admin else 3
    return {
        "client_user": {
            "user_name": client_user,
            "irods_zone": client_zone,
            "auth_info": {"auth_flag": auth_flag},
        },
        "proxy_user": {
            "user_name": proxy_user,
            "irods_zone": proxy_zone,
            "auth_info": {"auth_flag": auth_flag},
        },
        "collection": getattr(rei, "_collection", {"name": ""}),
        "data_object": getattr(rei, "_data_object", {"object_path": "", "write_flag": 0}),
        "operation_type": getattr(rei, "_operation_type", 0),
    }
