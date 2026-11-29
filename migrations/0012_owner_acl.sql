-- iRODS gives the creator of a collection or data object an explicit `own` ACL row, and
-- iCommands (`ils -A`) and GenQuery ACL columns show it. Access checks here already treat
-- owner_id as owner, so the row adds visibility, not access.
CREATE OR REPLACE FUNCTION rods_owner_acl_coll() RETURNS trigger AS $$
BEGIN
    INSERT INTO acls (target_kind, target_id, principal_id, permission_level)
    VALUES ('collection', NEW.collection_id, NEW.owner_id, 1200)
    ON CONFLICT (target_kind, target_id, principal_id) DO NOTHING;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION rods_owner_acl_obj() RETURNS trigger AS $$
BEGIN
    INSERT INTO acls (target_kind, target_id, principal_id, permission_level)
    VALUES ('object', NEW.object_id, NEW.owner_id, 1200)
    ON CONFLICT (target_kind, target_id, principal_id) DO NOTHING;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS rods_owner_acl_coll ON collections;
CREATE TRIGGER rods_owner_acl_coll AFTER INSERT ON collections
    FOR EACH ROW EXECUTE FUNCTION rods_owner_acl_coll();
DROP TRIGGER IF EXISTS rods_owner_acl_obj ON data_objects;
CREATE TRIGGER rods_owner_acl_obj AFTER INSERT ON data_objects
    FOR EACH ROW EXECUTE FUNCTION rods_owner_acl_obj();

INSERT INTO acls (target_kind, target_id, principal_id, permission_level)
SELECT 'collection', collection_id, owner_id, 1200 FROM collections
ON CONFLICT (target_kind, target_id, principal_id) DO NOTHING;
INSERT INTO acls (target_kind, target_id, principal_id, permission_level)
SELECT 'object', object_id, owner_id, 1200 FROM data_objects
ON CONFLICT (target_kind, target_id, principal_id) DO NOTHING;

-- ACL rows have no foreign key to their target: drop them with it.
CREATE OR REPLACE FUNCTION rods_drop_acl_coll() RETURNS trigger AS $$
BEGIN
    DELETE FROM acls WHERE target_kind = 'collection' AND target_id = OLD.collection_id;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION rods_drop_acl_obj() RETURNS trigger AS $$
BEGIN
    DELETE FROM acls WHERE target_kind = 'object' AND target_id = OLD.object_id;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS rods_drop_acl_coll ON collections;
CREATE TRIGGER rods_drop_acl_coll AFTER DELETE ON collections
    FOR EACH ROW EXECUTE FUNCTION rods_drop_acl_coll();
DROP TRIGGER IF EXISTS rods_drop_acl_obj ON data_objects;
CREATE TRIGGER rods_drop_acl_obj AFTER DELETE ON data_objects
    FOR EACH ROW EXECUTE FUNCTION rods_drop_acl_obj();

DELETE FROM acls a WHERE a.target_kind = 'collection'
    AND NOT EXISTS (SELECT 1 FROM collections c WHERE c.collection_id = a.target_id);
DELETE FROM acls a WHERE a.target_kind = 'object'
    AND NOT EXISTS (SELECT 1 FROM data_objects d WHERE d.object_id = a.target_id);
