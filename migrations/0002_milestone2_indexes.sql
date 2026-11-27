-- Milestone 2 additive indexes and coordinating resource defaults

CREATE INDEX IF NOT EXISTS idx_principal_memberships_member
    ON principal_memberships (member_id);

CREATE INDEX IF NOT EXISTS idx_resources_parent_id
    ON resources (parent_id);

CREATE INDEX IF NOT EXISTS idx_acls_principal
    ON acls (principal_id, target_kind, target_id);

ALTER TABLE resources
    ALTER COLUMN mover_url SET DEFAULT '',
    ALTER COLUMN vault_path SET DEFAULT '';
