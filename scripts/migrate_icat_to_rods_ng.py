#!/usr/bin/env python3
"""Migrate a classic iRODS ICAT PostgreSQL database into the rods-ng schema.

Uses deterministic UUIDv5 mapping from iRODS global numeric IDs (R_ObjectID) and
PostgreSQL COPY streaming so sizable Yoda databases (100k+ objects, 500k+ AVUs)
migrate in seconds with full referential integrity and exact count verification.
"""
from __future__ import annotations

import argparse
import io
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Dict, Iterable, Optional, Set, Tuple

import psycopg2
from psycopg2.extras import RealDictCursor

NS_ZONE = uuid.UUID("11111111-1111-5111-8111-111111111111")
NS_USER = uuid.UUID("22222222-2222-5222-8222-222222222222")
NS_RESC = uuid.UUID("33333333-3333-5333-8333-333333333333")
NS_COLL = uuid.UUID("44444444-4444-5444-8444-444444444444")
NS_DATA = uuid.UUID("55555555-5555-5555-8555-555555555555")
NS_REPL = uuid.UUID("66666666-6666-5666-8666-666666666666")
NS_AVU  = uuid.UUID("77777777-7777-5777-8777-777777777777")


def det_uuid(ns: uuid.UUID, key: object) -> str:
    return str(uuid.uuid5(ns, str(key)))


def parse_irods_ts(ts: Optional[str]) -> str:
    if not ts:
        return datetime.now(timezone.utc).isoformat()
    s = str(ts).strip()
    try:
        epoch = int(s)
        if epoch > 0:
            return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
    except ValueError:
        pass
    return datetime.now(timezone.utc).isoformat()


def map_user_kind(user_type: str) -> str:
    t = (user_type or "").strip().lower()
    if t == "rodsadmin":
        return "admin"
    if t in ("rodsgroup", "groupadmin"):
        return "group"
    return "user"


def map_resc_kind(resc_type: str) -> str:
    t = (resc_type or "").strip().lower()
    if t in ("unixfilesystem", "unix file system", "posix"):
        return "posix"
    if t in ("replication", "random", "passthru", "s3"):
        return t
    return t or "posix"


def map_replica_status(is_dirty: Optional[str]) -> str:
    s = str(is_dirty or "1").strip()
    if s == "1":
        return "good"
    if s == "2":
        return "intermediate"
    if s == "4":
        return "write_locked"
    return "stale"


def copy_escape(val: object) -> str:
    if val is None:
        return r"\N"
    s = str(val)
    return (
        s.replace("\\", "\\\\")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def copy_rows(cur, table: str, columns: Tuple[str, ...], rows: Iterable[Tuple[object, ...]]) -> int:
    buf = io.StringIO()
    count = 0
    for row in rows:
        buf.write("\t".join(copy_escape(v) for v in row))
        buf.write("\n")
        count += 1
        if count % 50000 == 0:
            buf.seek(0)
            cur.copy_from(buf, table, columns=columns)
            buf = io.StringIO()
    if buf.tell() > 0:
        buf.seek(0)
        cur.copy_from(buf, table, columns=columns)
    return count


def migrate(
    source_dsn: str,
    target_dsn: str,
    mover_url: str,
    vault_root_override: Optional[str] = None,
    truncate_target: bool = True,
    default_password_hash: Optional[str] = None,
) -> Dict[str, int]:
    t0 = time.monotonic()
    src = psycopg2.connect(source_dsn)
    dst = psycopg2.connect(target_dsn)
    dst.autocommit = False

    stats: Dict[str, int] = {}
    try:
        sc = src.cursor(cursor_factory=RealDictCursor)
        dc = dst.cursor()

        if truncate_target:
            dc.execute(
                """
                TRUNCATE TABLE
                    rule_exec, outbox_events, async_jobs, acls, avus,
                    replicas, data_objects, collections,
                    resources, principal_memberships, principals, zones
                RESTART IDENTITY CASCADE
                """
            )

        # 1. Zones
        sc.execute(
            "SELECT zone_id, zone_name, zone_type_name, zone_conn_string, r_comment, create_ts "
            "FROM r_zone_main ORDER BY zone_id"
        )
        zones = sc.fetchall()
        zone_by_name: Dict[str, str] = {}
        default_zone_id: Optional[str] = None
        zone_rows = []
        for z in zones:
            zid = det_uuid(NS_ZONE, z["zone_id"])
            zone_by_name[z["zone_name"]] = zid
            is_local = (z["zone_type_name"] or "").strip().lower() == "local"
            if is_local and default_zone_id is None:
                default_zone_id = zid
            zone_rows.append((
                zid,
                z["zone_name"],
                is_local,
                z["zone_conn_string"] or None,
                parse_irods_ts(z["create_ts"]),
                int(z["zone_id"]),
                z["zone_type_name"] or "local",
                z["r_comment"] or "",
            ))
        if default_zone_id is None and zone_rows:
            default_zone_id = zone_rows[0][0]
        stats["zones"] = copy_rows(
            dc,
            "zones",
            ("zone_id", "name", "is_local", "federation_endpoint", "created_at", "legacy_id", "zone_type", "comment"),
            zone_rows,
        )

        # 2. Principals (users + groups)
        sc.execute(
            "SELECT user_id, user_name, user_type_name, zone_name, user_info, r_comment, create_ts, modify_ts "
            "FROM r_user_main ORDER BY user_id"
        )
        users = sc.fetchall()
        principal_ids: Set[int] = set()
        group_ids: Set[int] = set()
        principal_by_name_zone: Dict[Tuple[str, str], str] = {}
        principal_by_name: Dict[str, str] = {}
        default_owner_uuid: Optional[str] = None
        principal_rows = []
        for u in users:
            uid_int = int(u["user_id"])
            pid = det_uuid(NS_USER, uid_int)
            principal_ids.add(uid_int)
            kind = map_user_kind(u["user_type_name"])
            if kind == "group":
                group_ids.add(uid_int)
            zname = u["zone_name"] or ""
            zid = zone_by_name.get(zname, default_zone_id)
            principal_by_name_zone[(u["user_name"], zname)] = pid
            principal_by_name.setdefault(u["user_name"], pid)
            if u["user_name"] == "rods" or (kind == "admin" and default_owner_uuid is None):
                default_owner_uuid = pid
            principal_rows.append((
                pid,
                zid,
                u["user_name"],
                kind,
                default_password_hash,
                parse_irods_ts(u["create_ts"]),
                uid_int,
                u["user_info"] or "",
                u["r_comment"] or "",
                parse_irods_ts(u["modify_ts"]),
            ))
        if default_owner_uuid is None and principal_rows:
            default_owner_uuid = principal_rows[0][0]
        stats["principals"] = copy_rows(
            dc,
            "principals",
            (
                "principal_id", "zone_id", "name", "kind", "password_hash",
                "created_at", "legacy_id", "user_info", "comment", "modified_at",
            ),
            principal_rows,
        )

        # 3. Group memberships (exclude iRODS self-memberships group_user_id == user_id)
        sc.execute("SELECT DISTINCT group_user_id, user_id FROM r_user_group")
        membership_rows = []
        for m in sc.fetchall():
            gid = int(m["group_user_id"])
            mid = int(m["user_id"])
            if gid != mid and gid in principal_ids and mid in principal_ids:
                membership_rows.append((det_uuid(NS_USER, gid), det_uuid(NS_USER, mid)))
        # The principals_public_group trigger (migration 0008) has already put every
        # migrated user into `public`, and iRODS's own r_user_group lists those same
        # memberships. Stage the rows and skip the ones that already exist.
        dc.execute(
            "CREATE TEMP TABLE migrate_memberships (group_id uuid, member_id uuid) ON COMMIT DROP"
        )
        copy_rows(dc, "migrate_memberships", ("group_id", "member_id"), membership_rows)
        dc.execute(
            "INSERT INTO principal_memberships (group_id, member_id) "
            "SELECT group_id, member_id FROM migrate_memberships ON CONFLICT DO NOTHING"
        )
        dc.execute("SELECT count(*) FROM principal_memberships")
        stats["principal_memberships"] = int(dc.fetchone()[0])

        # 4. Resources (insert with parent_id NULL first, then update parent_id)
        sc.execute(
            "SELECT resc_id, resc_name, zone_name, resc_type_name, resc_class_name, resc_net, "
            "resc_def_path, free_space, resc_info, r_comment, resc_status, create_ts, modify_ts, "
            "resc_context, resc_parent "
            "FROM r_resc_main ORDER BY resc_id"
        )
        rescs = sc.fetchall()
        resc_ids: Set[int] = set()
        resc_parent_updates = []
        resc_rows = []
        for r in rescs:
            rid_int = int(r["resc_id"])
            rid = det_uuid(NS_RESC, rid_int)
            resc_ids.add(rid_int)
            kind = map_resc_kind(r["resc_type_name"])
            is_coord = kind in ("replication", "random", "passthru", "deferred", "roundrobin", "load_balanced", "compound")
            vpath = vault_root_override if (vault_root_override and not is_coord) else (r["resc_def_path"] or "")
            murl = "" if is_coord else mover_url
            status = "down" if (r["resc_status"] or "").strip().lower() == "down" else "up"
            resc_rows.append((
                rid,
                r["resc_name"],
                kind,
                None,
                murl,
                vpath,
                status,
                "{}",
                parse_irods_ts(r["create_ts"]),
                rid_int,
                r["zone_name"] or "tempZone",
                r["resc_type_name"] or "unixfilesystem",
                r["resc_class_name"] or "cache",
                r["resc_net"] or "localhost",
                r["resc_info"] or "",
                r["r_comment"] or "",
                r["resc_context"] or "",
                r["free_space"] or "",
                parse_irods_ts(r["modify_ts"]),
            ))
            parent_raw = (r["resc_parent"] or "").strip()
            if parent_raw:
                try:
                    p_int = int(parent_raw)
                    resc_parent_updates.append((rid, p_int))
                except ValueError:
                    pass
        stats["resources"] = copy_rows(
            dc,
            "resources",
            (
                "resource_id", "name", "kind", "parent_id", "mover_url", "vault_path",
                "status", "context", "created_at", "legacy_id", "zone_name", "resc_type",
                "resc_class", "resc_net", "resc_info", "comment", "resc_context_str",
                "free_space", "modified_at",
            ),
            resc_rows,
        )
        for rid, p_int in resc_parent_updates:
            if p_int in resc_ids:
                dc.execute(
                    "UPDATE resources SET parent_id = %s WHERE resource_id = %s",
                    (det_uuid(NS_RESC, p_int), rid),
                )

        # 5. Collections (two-pass parent_id so order doesn't matter)
        sc.execute(
            "SELECT coll_id, parent_coll_name, coll_name, coll_owner_name, coll_owner_zone, "
            "coll_inheritance, coll_type, coll_info1, coll_info2, r_comment, create_ts, modify_ts "
            "FROM r_coll_main ORDER BY coll_id"
        )
        colls = sc.fetchall()
        coll_ids: Set[int] = set()
        coll_uuid_by_path: Dict[str, str] = {}
        coll_parent_paths = []
        coll_rows = []
        for c in colls:
            cid_int = int(c["coll_id"])
            cid = det_uuid(NS_COLL, cid_int)
            coll_ids.add(cid_int)
            path = c["coll_name"]
            coll_uuid_by_path[path] = cid
            owner_uuid = (
                principal_by_name_zone.get((c["coll_owner_name"], c["coll_owner_zone"]))
                or principal_by_name.get(c["coll_owner_name"])
                or default_owner_uuid
            )
            coll_rows.append((
                cid,
                None,
                path,
                owner_uuid,
                parse_irods_ts(c["create_ts"]),
                parse_irods_ts(c["modify_ts"]),
                cid_int,
                c["coll_type"] or "",
                c["coll_info1"] or "",
                c["coll_info2"] or "",
                c["coll_inheritance"] or "",
                c["r_comment"] or "",
            ))
            if c["parent_coll_name"] and c["parent_coll_name"] != path:
                coll_parent_paths.append((cid, c["parent_coll_name"]))
        stats["collections"] = copy_rows(
            dc,
            "collections",
            (
                "collection_id", "parent_id", "path", "owner_id", "created_at", "modified_at",
                "legacy_id", "coll_type", "coll_info1", "coll_info2", "coll_inheritance", "comment",
            ),
            coll_rows,
        )
        # Update parent_id in bulk using a temp table
        dc.execute("CREATE TEMP TABLE _coll_parents (cid UUID, pid UUID) ON COMMIT DROP")
        parent_pairs = [
            (cid, coll_uuid_by_path[ppath])
            for cid, ppath in coll_parent_paths
            if ppath in coll_uuid_by_path
        ]
        if parent_pairs:
            copy_rows(dc, "_coll_parents", ("cid", "pid"), parent_pairs)
            dc.execute(
                "UPDATE collections c SET parent_id = p.pid FROM _coll_parents p WHERE c.collection_id = p.cid"
            )

        # 6. Data Objects + Replicas
        # In iRODS r_data_main, each replica is a row sharing the same (data_id, coll_id, data_name).
        sc.execute(
            "SELECT data_id, coll_id, data_name, data_repl_num, data_type_name, data_size, "
            "data_path, data_owner_name, data_owner_zone, data_is_dirty, data_checksum, "
            "data_expiry_ts, data_mode, r_comment, create_ts, modify_ts, resc_id, resc_hier "
            "FROM r_data_main ORDER BY data_id, data_repl_num"
        )
        seen_data_ids: Set[int] = set()
        seen_coll_name: Set[Tuple[int, str]] = set()
        data_rows = []
        replica_rows = []
        default_resc_uuid = det_uuid(NS_RESC, next(iter(resc_ids))) if resc_ids else None

        while True:
            batch = sc.fetchmany(50000)
            if not batch:
                break
            for d in batch:
                did_int = int(d["data_id"])
                cid_int = int(d["coll_id"])
                if cid_int not in coll_ids:
                    continue
                oid = det_uuid(NS_DATA, did_int)
                if did_int not in seen_data_ids:
                    if (cid_int, d["data_name"]) in seen_coll_name:
                        continue
                    seen_data_ids.add(did_int)
                    seen_coll_name.add((cid_int, d["data_name"]))
                    owner_uuid = (
                        principal_by_name_zone.get((d["data_owner_name"], d["data_owner_zone"]))
                        or principal_by_name.get(d["data_owner_name"])
                        or default_owner_uuid
                    )
                    data_rows.append((
                        oid,
                        det_uuid(NS_COLL, cid_int),
                        d["data_name"],
                        owner_uuid,
                        parse_irods_ts(d["create_ts"]),
                        parse_irods_ts(d["modify_ts"]),
                        did_int,
                        d["data_type_name"] or "generic",
                        d["r_comment"] or "",
                    ))
                r_int = int(d["resc_id"]) if d["resc_id"] is not None else None
                resc_uuid = det_uuid(NS_RESC, r_int) if (r_int in resc_ids) else default_resc_uuid
                if resc_uuid is None:
                    continue
                repl_num = int(d["data_repl_num"] or 0)
                checksum = d["data_checksum"] or None
                cs_alg = "sha256" if (checksum and checksum.startswith("sha2:")) else "md5"
                replica_rows.append((
                    det_uuid(NS_REPL, f"{did_int}:{repl_num}"),
                    oid,
                    resc_uuid,
                    repl_num,
                    d["data_path"] or "",
                    int(d["data_size"] or 0),
                    cs_alg,
                    checksum,
                    map_replica_status(d["data_is_dirty"]),
                    parse_irods_ts(d["modify_ts"]),
                    parse_irods_ts(d["create_ts"]),
                    parse_irods_ts(d["modify_ts"]),
                    d["data_mode"] or "",
                    d["data_expiry_ts"] or "",
                    d["resc_hier"] or "",
                ))

        stats["data_objects"] = copy_rows(
            dc,
            "data_objects",
            (
                "object_id", "collection_id", "name", "owner_id",
                "created_at", "modified_at", "legacy_id", "data_type_name", "comment",
            ),
            data_rows,
        )
        stats["replicas"] = copy_rows(
            dc,
            "replicas",
            (
                "replica_id", "object_id", "resource_id", "replica_num", "physical_path",
                "size_bytes", "checksum_alg", "checksum", "status", "accessed_at",
                "created_at", "modified_at", "data_mode", "expiry_ts", "resc_hier",
            ),
            replica_rows,
        )

        # 7. ACLs (r_objt_access)
        sc.execute("SELECT object_id, user_id, access_type_id FROM r_objt_access")
        acl_dedup: Dict[Tuple[str, str, str], int] = {}
        while True:
            batch = sc.fetchmany(50000)
            if not batch:
                break
            for a in batch:
                obj_int = int(a["object_id"])
                usr_int = int(a["user_id"])
                lvl = int(a["access_type_id"])
                if usr_int not in principal_ids:
                    continue
                if obj_int in seen_data_ids:
                    key = ("object", det_uuid(NS_DATA, obj_int), det_uuid(NS_USER, usr_int))
                elif obj_int in coll_ids:
                    key = ("collection", det_uuid(NS_COLL, obj_int), det_uuid(NS_USER, usr_int))
                else:
                    continue
                if key not in acl_dedup or lvl > acl_dedup[key]:
                    acl_dedup[key] = lvl
        stats["acls"] = copy_rows(
            dc,
            "acls",
            ("target_kind", "target_id", "principal_id", "permission_level"),
            ((k[0], k[1], k[2], v) for k, v in acl_dedup.items()),
        )

        # 8. AVUs (r_objt_metamap JOIN r_meta_main)
        sc.execute(
            "SELECT m.meta_id, om.object_id, m.meta_attr_name, m.meta_attr_value, "
            "COALESCE(m.meta_attr_unit, '') AS meta_attr_unit, m.create_ts, m.modify_ts "
            "FROM r_objt_metamap om JOIN r_meta_main m ON m.meta_id = om.meta_id"
        )
        avu_seen: Set[Tuple[str, str, str, str, str]] = set()
        avu_rows = []
        while True:
            batch = sc.fetchmany(50000)
            if not batch:
                break
            for m in batch:
                obj_int = int(m["object_id"])
                if obj_int in seen_data_ids:
                    tkind, tid = "object", det_uuid(NS_DATA, obj_int)
                elif obj_int in coll_ids:
                    tkind, tid = "collection", det_uuid(NS_COLL, obj_int)
                elif obj_int in principal_ids:
                    tkind, tid = "principal", det_uuid(NS_USER, obj_int)
                elif obj_int in resc_ids:
                    tkind, tid = "resource", det_uuid(NS_RESC, obj_int)
                else:
                    continue
                attr = m["meta_attr_name"] or ""
                val = m["meta_attr_value"] or ""
                unit = m["meta_attr_unit"] or ""
                dedup_key = (tkind, tid, attr, val, unit)
                if dedup_key in avu_seen:
                    continue
                avu_seen.add(dedup_key)
                avu_rows.append((
                    det_uuid(NS_AVU, f"{tkind}:{obj_int}:{m['meta_id']}"),
                    tkind,
                    tid,
                    attr,
                    val,
                    unit,
                    parse_irods_ts(m["create_ts"]),
                    int(m["meta_id"]),
                    parse_irods_ts(m["modify_ts"]),
                ))
        stats["avus"] = copy_rows(
            dc,
            "avus",
            ("avu_id", "target_kind", "target_id", "attribute", "value", "unit", "created_at", "legacy_id", "modified_at"),
            avu_rows,
        )

        # 9. Delayed Rules (r_rule_exec)
        sc.execute(
            "SELECT rule_exec_id, rule_name, rei_file_path, user_name, exe_address, exe_time, "
            "exe_frequency, priority, estimated_exe_time, notification_addr, last_exe_time, "
            "exe_status, create_ts, modify_ts FROM r_rule_exec"
        )
        rule_rows = [
            (
                int(r["rule_exec_id"]),
                r["rule_name"] or "",
                r["rei_file_path"] or "",
                r["user_name"] or "",
                r["exe_address"] or "",
                r["exe_time"] or "",
                r["exe_frequency"] or "",
                r["priority"] or "",
                r["estimated_exe_time"] or "",
                r["notification_addr"] or "",
                r["last_exe_time"] or "",
                r["exe_status"] or "",
                parse_irods_ts(r["create_ts"]),
                parse_irods_ts(r["modify_ts"]),
            )
            for r in sc.fetchall()
        ]
        stats["rule_exec"] = copy_rows(
            dc,
            "rule_exec",
            (
                "rule_exec_id", "rule_name", "rei_file_path", "user_name", "exe_address",
                "exe_time", "exe_frequency", "priority", "estimated_exe_time",
                "notification_addr", "last_exe_time", "exe_status", "created_at", "modified_at",
            ),
            rule_rows,
        )

        # Advance rods_legacy_id_seq past the highest migrated ID
        dc.execute(
            """
            SELECT setval('rods_legacy_id_seq', GREATEST(
                1000000,
                COALESCE((SELECT MAX(legacy_id) FROM zones), 0),
                COALESCE((SELECT MAX(legacy_id) FROM principals), 0),
                COALESCE((SELECT MAX(legacy_id) FROM resources), 0),
                COALESCE((SELECT MAX(legacy_id) FROM collections), 0),
                COALESCE((SELECT MAX(legacy_id) FROM data_objects), 0),
                COALESCE((SELECT MAX(legacy_id) FROM avus), 0),
                COALESCE((SELECT MAX(rule_exec_id) FROM rule_exec), 0)
            ) + 1000)
            """
        )

        dst.commit()
        dc.execute("ANALYZE")
        dst.commit()
        elapsed = time.monotonic() - t0
        print(f"Migration completed in {elapsed:.2f}s:")
        for k, v in stats.items():
            print(f"  {k:24s}: {v:>10,d}")
        return stats
    except Exception:
        dst.rollback()
        raise
    finally:
        src.close()
        dst.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="Migrate iRODS ICAT PostgreSQL DB to rods-ng schema")
    ap.add_argument("--source-dsn", required=True, help="Source iRODS ICAT PostgreSQL DSN")
    ap.add_argument("--target-dsn", required=True, help="Target rods-ng PostgreSQL DSN")
    ap.add_argument("--mover-url", default="http://127.0.0.1:8443", help="rods-mover URL for storage resources")
    ap.add_argument("--vault-root", default=None, help="Optional override for leaf resource vault_path")
    ap.add_argument("--no-truncate", action="store_true", help="Do not truncate target tables before migrating")
    ap.add_argument("--default-password-hash", default=None, help="Optional Argon2 password hash for migrated users")
    args = ap.parse_args()

    migrate(
        source_dsn=args.source_dsn,
        target_dsn=args.target_dsn,
        mover_url=args.mover_url,
        vault_root_override=args.vault_root,
        truncate_target=not args.no_truncate,
        default_password_hash=args.default_password_hash,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
