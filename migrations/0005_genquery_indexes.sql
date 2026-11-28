-- Functional & pattern indexes for GenQuery1 ID lookups and prefix LIKE queries.
-- GenQuery1 exposes legacy_id (with UUID fallback) as text via
-- COALESCE(legacy_id::text, <uuid_col>::text), which cannot use plain BIGINT
-- indexes without matching expression indexes.

CREATE INDEX IF NOT EXISTS idx_data_objects_genquery_id
    ON data_objects ((COALESCE(legacy_id::text, object_id::text)));

CREATE INDEX IF NOT EXISTS idx_collections_genquery_id
    ON collections ((COALESCE(legacy_id::text, collection_id::text)));

CREATE INDEX IF NOT EXISTS idx_principals_genquery_id
    ON principals ((COALESCE(legacy_id::text, principal_id::text)));

CREATE INDEX IF NOT EXISTS idx_resources_genquery_id
    ON resources ((COALESCE(legacy_id::text, resource_id::text)));

CREATE INDEX IF NOT EXISTS idx_avus_genquery_id
    ON avus ((COALESCE(legacy_id::text, avu_id::text)));

-- Prefix LIKE acceleration for COLL_NAME like '/zone/...' queries regardless of DB collation.
CREATE INDEX IF NOT EXISTS idx_collections_path_pattern
    ON collections (path text_pattern_ops);
