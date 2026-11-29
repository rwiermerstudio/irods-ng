-- Numeric ticket ids for GenQuery TICKET_ID (iticket ls shows and accepts them).
ALTER TABLE tickets ADD COLUMN IF NOT EXISTS legacy_id BIGINT;
ALTER TABLE tickets ALTER COLUMN legacy_id SET DEFAULT nextval('rods_legacy_id_seq');
UPDATE tickets SET legacy_id = nextval('rods_legacy_id_seq') WHERE legacy_id IS NULL;

-- Tickets have no foreign key to their target either: drop them with it.
CREATE OR REPLACE FUNCTION rods_drop_tickets_coll() RETURNS trigger AS $$
BEGIN
    DELETE FROM tickets WHERE target_kind = 'collection' AND target_id = OLD.collection_id;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION rods_drop_tickets_obj() RETURNS trigger AS $$
BEGIN
    DELETE FROM tickets WHERE target_kind = 'object' AND target_id = OLD.object_id;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS rods_drop_tickets_coll ON collections;
CREATE TRIGGER rods_drop_tickets_coll AFTER DELETE ON collections
    FOR EACH ROW EXECUTE FUNCTION rods_drop_tickets_coll();
DROP TRIGGER IF EXISTS rods_drop_tickets_obj ON data_objects;
CREATE TRIGGER rods_drop_tickets_obj AFTER DELETE ON data_objects
    FOR EACH ROW EXECUTE FUNCTION rods_drop_tickets_obj();
