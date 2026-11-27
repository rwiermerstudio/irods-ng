#!/usr/bin/env python3
"""Seed a sizable, realistic Yoda dataset into a stock iRODS ICAT PostgreSQL database.

Adds:
  - 60 research groups + 60 vault groups (with Yoda category/subcategory/schema/manager AVUs)
  - 100 users distributed across groups (+ adds existing `researcher` to 15 groups)
  - 2,400+ collections (group homes + nested project folders)
  - 50,000 data objects (replicas on irodsResc)
  - ~200,000 AVUs (on data objects, collections, and groups)
  - ~60,000 ACLs (r_objt_access)

Uses PostgreSQL COPY so seeding completes in a few seconds.
"""
from __future__ import annotations

import argparse
import io
import sys
import time
from typing import Iterable, Tuple

import psycopg2


def copy_rows(cur, table: str, cols: Tuple[str, ...], rows: Iterable[Tuple[object, ...]]) -> int:
    buf = io.StringIO()
    n = 0
    for r in rows:
        buf.write("\t".join(str(v).replace("\\", "\\\\").replace("\t", " ").replace("\n", " ") for v in r))
        buf.write("\n")
        n += 1
        if n % 50000 == 0:
            buf.seek(0)
            cur.copy_from(buf, table, columns=cols)
            buf = io.StringIO()
    if buf.tell() > 0:
        buf.seek(0)
        cur.copy_from(buf, table, columns=cols)
    return n


def seed(
    dsn: str,
    num_groups: int = 60,
    num_users: int = 100,
    folders_per_group: int = 40,
    objects_per_folder: int = 20,
) -> None:
    t0 = time.monotonic()
    conn = psycopg2.connect(dsn)
    conn.autocommit = False
    cur = conn.cursor()

    try:
        # Discover zone, primary resource, researcher user_id, and current max R_ObjectID
        cur.execute("SELECT zone_name FROM r_zone_main WHERE zone_type_name = 'local' LIMIT 1")
        zone = cur.fetchone()[0]

        cur.execute("SELECT resc_id, resc_name, resc_def_path FROM r_resc_main WHERE resc_type_name = 'unixfilesystem' ORDER BY resc_id LIMIT 1")
        row = cur.fetchone()
        if not row:
            cur.execute("SELECT resc_id, resc_name, resc_def_path FROM r_resc_main LIMIT 1")
            row = cur.fetchone()
        resc_id, resc_name, vault_path = int(row[0]), row[1], row[2] or "/var/lib/irods/Vault"

        cur.execute("SELECT user_id FROM r_user_main WHERE user_name = 'researcher' LIMIT 1")
        res_row = cur.fetchone()
        researcher_id = int(res_row[0]) if res_row else None

        cur.execute("SELECT user_id FROM r_user_main WHERE user_name = 'rods' LIMIT 1")
        rods_id = int(cur.fetchone()[0])

        # Check if already seeded
        cur.execute("SELECT COUNT(*) FROM r_user_main WHERE user_name = 'research-bench-001'")
        if cur.fetchone()[0] > 0:
            print("Database already seeded with benchmark data; skipping.")
            return

        cur.execute("SELECT nextval('R_ObjectID')")
        next_id = max(int(cur.fetchone()[0]) + 1000, 500000)

        def alloc() -> int:
            nonlocal next_id
            next_id += 1
            return next_id

        ts = f"{int(time.time()):011d}"

        # 1. Users + Groups
        user_rows = []
        group_member_rows = []
        meta_rows = []
        metamap_rows = []
        coll_rows = []
        data_rows = []
        acl_rows = []

        def add_avu(obj_id: int, attr: str, val: str, unit: str = "") -> None:
            mid = alloc()
            meta_rows.append((mid, attr, val, unit, "", ts, ts))
            metamap_rows.append((obj_id, mid, ts, ts))

        bench_user_ids = []
        for i in range(1, num_users + 1):
            uid = alloc()
            uname = f"benchuser{i:03d}"
            bench_user_ids.append((uid, uname))
            user_rows.append((uid, uname, "rodsuser", zone, "", "", ts, ts))
            group_member_rows.append((uid, uid, ts, ts))
            # Home collection
            hcid = alloc()
            coll_rows.append((hcid, f"/{zone}/home", f"/{zone}/home/{uname}", uname, zone, 0, "", "", "", "", "", "", ts, ts))
            acl_rows.append((hcid, uid, 1200, ts, ts))

        # 2. Research groups + Vault groups + Collections + Objects + AVUs + ACLs
        for g in range(1, num_groups + 1):
            gid = alloc()
            gname = f"research-bench-{g:03d}"
            cat = f"department-{(g % 10) + 1:02d}"
            subcat = f"team-{(g % 4) + 1:02d}"

            user_rows.append((gid, gname, "rodsgroup", zone, "", "", ts, ts))
            group_member_rows.append((gid, gid, ts, ts))
            group_member_rows.append((gid, rods_id, ts, ts))

            # Add 5 benchmark users + researcher (for first 15 groups)
            for k in range(5):
                u_uid, u_name = bench_user_ids[(g * 3 + k) % len(bench_user_ids)]
                group_member_rows.append((gid, u_uid, ts, ts))
            if researcher_id and g <= 15:
                group_member_rows.append((gid, researcher_id, ts, ts))
                add_avu(gid, "manager", f"researcher#{zone}")

            add_avu(gid, "category", cat)
            add_avu(gid, "subcategory", subcat)
            add_avu(gid, "description", f"Benchmark research group {g:03d} in {cat}")
            add_avu(gid, "schema_id", "default-3")
            add_avu(gid, "data_classification", "Basic")

            # Group home collection
            gcid = alloc()
            gpath = f"/{zone}/home/{gname}"
            coll_rows.append((gcid, f"/{zone}/home", gpath, "rods", zone, 0, "1", "", "", "", "", "", ts, ts))
            acl_rows.append((gcid, gid, 1120, ts, ts))
            acl_rows.append((gcid, rods_id, 1200, ts, ts))
            add_avu(gcid, "org_status", "FOLDER")

            # Vault group
            vgid = alloc()
            vgname = f"vault-bench-{g:03d}"
            user_rows.append((vgid, vgname, "rodsgroup", zone, "", "", ts, ts))
            group_member_rows.append((vgid, vgid, ts, ts))
            group_member_rows.append((vgid, rods_id, ts, ts))
            if researcher_id and g <= 15:
                group_member_rows.append((vgid, researcher_id, ts, ts))
            vgcid = alloc()
            vgpath = f"/{zone}/home/{vgname}"
            coll_rows.append((vgcid, f"/{zone}/home", vgpath, "rods", zone, 0, "1", "", "", "", "", "", ts, ts))
            acl_rows.append((vgcid, vgid, 1050, ts, ts))
            acl_rows.append((vgcid, rods_id, 1200, ts, ts))

            # Subcollections + Data Objects
            for f in range(1, folders_per_group + 1):
                fcid = alloc()
                fpath = f"{gpath}/study-{f:03d}"
                coll_rows.append((fcid, gpath, fpath, "rods", zone, 0, "1", "", "", "", "", "", ts, ts))
                acl_rows.append((fcid, gid, 1120, ts, ts))
                add_avu(fcid, "org_status", "FOLDER")
                add_avu(fcid, "Title", f"Study {g:03d}-{f:03d} Experimental Dataset")
                add_avu(fcid, "License", "Creative Commons Attribution 4.0 International Public License")

                for o in range(1, objects_per_folder + 1):
                    did = alloc()
                    dname = f"sample_{g:03d}_{f:03d}_{o:03d}.csv"
                    dpath = f"{vault_path}/home/{gname}/study-{f:03d}/{dname}"
                    dsize = 4096 * ((o % 32) + 1)
                    data_rows.append((
                        did, fcid, dname, 0, "", "generic", dsize, resc_name,
                        dpath, "rods", zone, "1", "", "", "", 0, "", "", ts, ts, resc_id, resc_name,
                    ))
                    acl_rows.append((did, gid, 1120, ts, ts))
                    # 4 AVUs per object -> ~192,000+ object AVUs
                    add_avu(did, "project", f"proj-{g:03d}")
                    add_avu(did, "sample_type", "genomics" if (o % 2 == 0) else "imaging")
                    add_avu(did, "quality", "validated" if (o % 3 != 0) else "raw")
                    add_avu(did, "batch", f"batch-{(f % 8) + 1}")

        print(
            f"Prepared: {len(user_rows)} principals, {len(coll_rows)} collections, "
            f"{len(data_rows)} data objects, {len(meta_rows)} AVUs, {len(acl_rows)} ACLs. Writing via COPY..."
        )

        copy_rows(cur, "r_user_main", ("user_id", "user_name", "user_type_name", "zone_name", "user_info", "r_comment", "create_ts", "modify_ts"), user_rows)
        copy_rows(cur, "r_user_group", ("group_user_id", "user_id", "create_ts", "modify_ts"), group_member_rows)
        copy_rows(cur, "r_coll_main", ("coll_id", "parent_coll_name", "coll_name", "coll_owner_name", "coll_owner_zone", "coll_map_id", "coll_inheritance", "coll_type", "coll_info1", "coll_info2", "coll_expiry_ts", "r_comment", "create_ts", "modify_ts"), coll_rows)
        copy_rows(cur, "r_data_main", ("data_id", "coll_id", "data_name", "data_repl_num", "data_version", "data_type_name", "data_size", "resc_name", "data_path", "data_owner_name", "data_owner_zone", "data_is_dirty", "data_status", "data_checksum", "data_expiry_ts", "data_map_id", "data_mode", "r_comment", "create_ts", "modify_ts", "resc_id", "resc_hier"), data_rows)
        copy_rows(cur, "r_objt_access", ("object_id", "user_id", "access_type_id", "create_ts", "modify_ts"), acl_rows)
        copy_rows(cur, "r_meta_main", ("meta_id", "meta_attr_name", "meta_attr_value", "meta_attr_unit", "r_comment", "create_ts", "modify_ts"), meta_rows)
        copy_rows(cur, "r_objt_metamap", ("object_id", "meta_id", "create_ts", "modify_ts"), metamap_rows)

        cur.execute("SELECT setval('R_ObjectID', %s)", (next_id + 1000,))
        conn.commit()
        cur.execute("ANALYZE")
        conn.commit()
        print(f"Seeded sizable Yoda ICAT database in {time.monotonic() - t0:.2f}s!")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="Seed sizable Yoda dataset into stock iRODS ICAT PostgreSQL")
    ap.add_argument("--dsn", default="postgres://irodsdb:yodadev@127.0.0.1:5434/ICAT")
    ap.add_argument("--groups", type=int, default=60)
    ap.add_argument("--users", type=int, default=100)
    ap.add_argument("--folders-per-group", type=int, default=40)
    ap.add_argument("--objects-per-folder", type=int, default=20)
    args = ap.parse_args()
    seed(args.dsn, args.groups, args.users, args.folders_per_group, args.objects_per_folder)
    return 0


if __name__ == "__main__":
    sys.exit(main())
