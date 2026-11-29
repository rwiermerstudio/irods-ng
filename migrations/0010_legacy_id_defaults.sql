-- Every catalog row gets a numeric legacy_id. The iCommands parse DATA_ID, COLL_ID,
-- USER_ID, RESC_ID, ZONE_ID and META_*_ATTR_ID as integers (the iRODS filesystem library
-- calls std::stoll on obj-stat's dataId), so the UUID fallback breaks `ils` on catalogs that
-- were not migrated from an iCAT. Rows created by code paths that do not set legacy_id
-- (bootstrap, home collections, HTTP uploads, resources) now take one from the sequence.
-- The iCAT migration still inserts the original IDs explicitly and advances the sequence.
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['zones', 'principals', 'resources', 'collections', 'data_objects', 'avus'] LOOP
        EXECUTE format(
            'ALTER TABLE %I ALTER COLUMN legacy_id SET DEFAULT nextval(''rods_legacy_id_seq'')', t);
        EXECUTE format(
            'UPDATE %I SET legacy_id = nextval(''rods_legacy_id_seq'') WHERE legacy_id IS NULL', t);
    END LOOP;
END
$$;
