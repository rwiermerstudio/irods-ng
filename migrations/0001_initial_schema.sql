-- Clean-room iRODS PostgreSQL 16+ Catalog Schema (v1)

CREATE TABLE IF NOT EXISTS zones (
    zone_id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    is_local BOOLEAN NOT NULL DEFAULT TRUE,
    federation_endpoint TEXT,
    public_key TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS principals (
    principal_id UUID PRIMARY KEY,
    zone_id UUID NOT NULL REFERENCES zones(zone_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('user', 'group', 'admin')),
    auth_subject TEXT,
    password_hash TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (zone_id, name)
);

CREATE TABLE IF NOT EXISTS principal_memberships (
    group_id UUID NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    member_id UUID NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, member_id)
);

CREATE TABLE IF NOT EXISTS resources (
    resource_id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('posix', 's3', 'replication', 'random', 'passthru')),
    parent_id UUID REFERENCES resources(resource_id) ON DELETE SET NULL,
    mover_url TEXT NOT NULL,
    vault_path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'up' CHECK (status IN ('up', 'down')),
    context JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS collections (
    collection_id UUID PRIMARY KEY,
    parent_id UUID REFERENCES collections(collection_id) ON DELETE CASCADE,
    path TEXT NOT NULL UNIQUE,
    owner_id UUID NOT NULL REFERENCES principals(principal_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    modified_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_collections_path_prefix ON collections (path text_pattern_ops);

CREATE TABLE IF NOT EXISTS data_objects (
    object_id UUID PRIMARY KEY,
    collection_id UUID NOT NULL REFERENCES collections(collection_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    owner_id UUID NOT NULL REFERENCES principals(principal_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    modified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (collection_id, name)
);

CREATE TABLE IF NOT EXISTS replicas (
    replica_id UUID PRIMARY KEY,
    object_id UUID NOT NULL REFERENCES data_objects(object_id) ON DELETE CASCADE,
    resource_id UUID NOT NULL REFERENCES resources(resource_id),
    replica_num INT NOT NULL,
    physical_path TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    checksum_alg TEXT NOT NULL DEFAULT 'sha256',
    checksum TEXT,
    status TEXT NOT NULL CHECK (status IN ('intermediate', 'write_locked', 'good', 'stale')),
    accessed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    modified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (object_id, replica_num)
);

CREATE INDEX IF NOT EXISTS idx_replicas_object_status ON replicas (object_id, status);

CREATE TABLE IF NOT EXISTS avus (
    avu_id UUID PRIMARY KEY,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('object', 'collection', 'resource', 'principal')),
    target_id UUID NOT NULL,
    attribute TEXT NOT NULL,
    value TEXT NOT NULL,
    unit TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (target_kind, target_id, attribute, value, unit)
);

CREATE INDEX IF NOT EXISTS idx_avus_lookup ON avus (target_kind, target_id);
CREATE INDEX IF NOT EXISTS idx_avus_attr_val ON avus (attribute, value);

CREATE TABLE IF NOT EXISTS acls (
    target_kind TEXT NOT NULL CHECK (target_kind IN ('object', 'collection')),
    target_id UUID NOT NULL,
    principal_id UUID NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    permission_level SMALLINT NOT NULL,
    PRIMARY KEY (target_kind, target_id, principal_id)
);

CREATE TABLE IF NOT EXISTS outbox_events (
    event_id BIGSERIAL PRIMARY KEY,
    topic TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_outbox_unpublished ON outbox_events (event_id) WHERE published_at IS NULL;

CREATE TABLE IF NOT EXISTS async_jobs (
    job_id UUID PRIMARY KEY,
    job_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    run_after TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_until TIMESTAMPTZ,
    attempts INT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_async_jobs_claimable ON async_jobs (run_after) WHERE status = 'queued';
