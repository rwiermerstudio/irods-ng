-- iRODS puts every user of a zone in the built-in `public` group (Yoda relies on it,
-- e.g. for publication landing pages and group listings). `rods-ctrl migrate` creates
-- the group per zone; this trigger keeps new users in it, whichever API created them.
CREATE OR REPLACE FUNCTION rods_add_to_public_group() RETURNS trigger AS $$
BEGIN
    IF NEW.kind <> 'group' THEN
        INSERT INTO principal_memberships (group_id, member_id)
        SELECT p.principal_id, NEW.principal_id
        FROM principals p
        WHERE p.zone_id = NEW.zone_id AND p.name = 'public' AND p.kind = 'group'
        ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS principals_public_group ON principals;
CREATE TRIGGER principals_public_group
    AFTER INSERT ON principals
    FOR EACH ROW EXECUTE FUNCTION rods_add_to_public_group();
