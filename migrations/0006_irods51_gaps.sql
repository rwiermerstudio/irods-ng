-- Milestone 6: iRODS 5.1 Parity Gaps
-- Adds:
--   1. roundrobin / deferred / load_balanced coordinating resource kinds
--   2. groupadmin principal kind
--   3. Delay Server execution columns on rule_exec
--   4. User-facing Tickets table (iticket)
--   5. Built-in Logical Quotas table (iRODS 5.1 passive logical quotas)

-- 1. Expand resources.kind CHECK constraint
ALTER TABLE resources DROP CONSTRAINT IF EXISTS resources_kind_check;
ALTER TABLE resources ADD CONSTRAINT resources_kind_check CHECK (
    kind IN (
        'replication', 'random', 'passthru', 'roundrobin', 'deferred', 'load_balanced',
        'posix', 'unixfilesystem',
        's3', 'gcs', 'azblob', 'azdls', 'azfile',
        'swift', 'sftp', 'webdav', 'ftp', 'webhdfs',
        'oss', 'b2', 'memory'
    )
);

-- 2. Expand principals.kind CHECK constraint to include groupadmin
ALTER TABLE principals DROP CONSTRAINT IF EXISTS principals_kind_check;
ALTER TABLE principals ADD CONSTRAINT principals_kind_check CHECK (
    kind IN ('user', 'group', 'admin', 'groupadmin')
);

-- 3. Delay Server scheduling columns on rule_exec
ALTER TABLE rule_exec
    ADD COLUMN IF NOT EXISTS rule_body TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS repeat_remaining INT,
    ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_rule_exec_due ON rule_exec (exe_status, next_run_at);

-- 4. User-facing Tickets (iticket)
CREATE TABLE IF NOT EXISTS tickets (
    ticket_id UUID PRIMARY KEY,
    ticket_string TEXT NOT NULL UNIQUE,
    ticket_type TEXT NOT NULL CHECK (ticket_type IN ('read', 'write')),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('object', 'collection')),
    target_id UUID NOT NULL,
    owner_id UUID NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    uses_limit BIGINT NOT NULL DEFAULT 0,
    uses_count BIGINT NOT NULL DEFAULT 0,
    write_file_limit BIGINT NOT NULL DEFAULT 10,
    write_file_count BIGINT NOT NULL DEFAULT 0,
    write_byte_limit BIGINT NOT NULL DEFAULT 0,
    write_byte_count BIGINT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tickets_owner ON tickets (owner_id);

-- 5. Built-in Logical Quotas (iRODS 5.1 style)
CREATE TABLE IF NOT EXISTS logical_quotas (
    collection_id UUID PRIMARY KEY REFERENCES collections(collection_id) ON DELETE CASCADE,
    max_objects BIGINT,
    max_bytes BIGINT,
    current_objects BIGINT NOT NULL DEFAULT 0,
    current_bytes BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
