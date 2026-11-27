-- Milestone 3: Yoda & iRODS ICAT full compatibility extensions
-- Adds legacy numeric IDs, iRODS resource/collection/data metadata columns,
-- delayed rule execution queue, and indexes for high-performance GenQuery1/2.

-- 1. Legacy numeric IDs for exact iRODS GenQuery1/2 compatibility
ALTER TABLE zones
    ADD COLUMN IF NOT EXISTS legacy_id BIGINT UNIQUE,
    ADD COLUMN IF NOT EXISTS zone_type TEXT NOT NULL DEFAULT 'local',
    ADD COLUMN IF NOT EXISTS comment TEXT NOT NULL DEFAULT '';

ALTER TABLE principals
    ADD COLUMN IF NOT EXISTS legacy_id BIGINT UNIQUE,
    ADD COLUMN IF NOT EXISTS user_info TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS comment TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS modified_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

ALTER TABLE resources
    ADD COLUMN IF NOT EXISTS legacy_id BIGINT UNIQUE,
    ADD COLUMN IF NOT EXISTS zone_name TEXT NOT NULL DEFAULT 'tempZone',
    ADD COLUMN IF NOT EXISTS resc_type TEXT NOT NULL DEFAULT 'unixfilesystem',
    ADD COLUMN IF NOT EXISTS resc_class TEXT NOT NULL DEFAULT 'cache',
    ADD COLUMN IF NOT EXISTS resc_net TEXT NOT NULL DEFAULT 'localhost',
    ADD COLUMN IF NOT EXISTS resc_info TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS comment TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS resc_context_str TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS free_space TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS modified_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- Relax resources.kind check to allow standard iRODS resource types (unixfilesystem, passthru, random, replication, deferred, roundrobin, load_balanced, compound, mockarchive, etc.)
ALTER TABLE resources DROP CONSTRAINT IF EXISTS resources_kind_check;

ALTER TABLE collections
    ADD COLUMN IF NOT EXISTS legacy_id BIGINT UNIQUE,
    ADD COLUMN IF NOT EXISTS coll_type TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS coll_info1 TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS coll_info2 TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS coll_inheritance TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS comment TEXT NOT NULL DEFAULT '';

ALTER TABLE data_objects
    ADD COLUMN IF NOT EXISTS legacy_id BIGINT UNIQUE,
    ADD COLUMN IF NOT EXISTS data_type_name TEXT NOT NULL DEFAULT 'generic',
    ADD COLUMN IF NOT EXISTS comment TEXT NOT NULL DEFAULT '';

ALTER TABLE replicas
    ADD COLUMN IF NOT EXISTS data_mode TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS expiry_ts TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS resc_hier TEXT NOT NULL DEFAULT '';

ALTER TABLE avus
    ADD COLUMN IF NOT EXISTS legacy_id BIGINT,
    ADD COLUMN IF NOT EXISTS modified_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- Sequences for newly created entities so legacy_id is always populated
CREATE SEQUENCE IF NOT EXISTS rods_legacy_id_seq START WITH 1000000;

-- 2. Delayed rule execution table (maps r_rule_exec / RULE_EXEC_*)
CREATE TABLE IF NOT EXISTS rule_exec (
    rule_exec_id BIGINT PRIMARY KEY DEFAULT nextval('rods_legacy_id_seq'),
    rule_name TEXT NOT NULL,
    rei_file_path TEXT NOT NULL DEFAULT '',
    user_name TEXT NOT NULL,
    exe_address TEXT NOT NULL DEFAULT '',
    exe_time TEXT NOT NULL DEFAULT '',
    exe_frequency TEXT NOT NULL DEFAULT '',
    priority TEXT NOT NULL DEFAULT '',
    estimated_exe_time TEXT NOT NULL DEFAULT '',
    notification_addr TEXT NOT NULL DEFAULT '',
    last_exe_time TEXT NOT NULL DEFAULT '',
    exe_status TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    modified_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Performance indexes for Yoda-scale GenQuery1/2 workloads (50k+ objects, 250k+ AVUs)
CREATE INDEX IF NOT EXISTS idx_collections_parent_id ON collections (parent_id);
CREATE INDEX IF NOT EXISTS idx_collections_owner_id ON collections (owner_id);
CREATE INDEX IF NOT EXISTS idx_data_objects_coll_name ON data_objects (collection_id, name);
CREATE INDEX IF NOT EXISTS idx_data_objects_owner_id ON data_objects (owner_id);
CREATE INDEX IF NOT EXISTS idx_data_objects_name ON data_objects (name);
CREATE INDEX IF NOT EXISTS idx_replicas_resource_id ON replicas (resource_id);
CREATE INDEX IF NOT EXISTS idx_replicas_object_repl ON replicas (object_id, replica_num);
CREATE INDEX IF NOT EXISTS idx_avus_target_attr ON avus (target_kind, target_id, attribute);
CREATE INDEX IF NOT EXISTS idx_avus_attr_val_kind ON avus (target_kind, attribute, value);
CREATE INDEX IF NOT EXISTS idx_acls_principal_target ON acls (principal_id, target_kind, target_id);
CREATE INDEX IF NOT EXISTS idx_acls_target_perm ON acls (target_kind, target_id, permission_level);
CREATE INDEX IF NOT EXISTS idx_principal_memberships_member ON principal_memberships (member_id, group_id);
CREATE INDEX IF NOT EXISTS idx_principals_kind_name ON principals (kind, name);
