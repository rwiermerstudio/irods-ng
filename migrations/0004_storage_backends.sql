-- Expand resources.kind CHECK constraint to support all major storage & filesystem backends.
ALTER TABLE resources DROP CONSTRAINT IF EXISTS resources_kind_check;
ALTER TABLE resources ADD CONSTRAINT resources_kind_check CHECK (
    kind IN (
        -- Coordinating resource types
        'replication', 'random', 'passthru',
        -- Leaf storage & filesystem backends
        'posix', 'unixfilesystem',
        's3', 'gcs', 'azblob', 'azdls', 'azfile',
        'swift', 'sftp', 'webdav', 'ftp', 'webhdfs',
        'oss', 'b2', 'memory'
    )
);
