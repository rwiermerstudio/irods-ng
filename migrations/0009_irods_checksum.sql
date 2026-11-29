-- Catalog checksums come in two spellings: the iRODS protocol paths store
-- "sha2:<base64>", the irods-ng HTTP upload path stores the hex SHA-256 digest.
-- iRODS clients (GenQuery DATA_CHECKSUM, obj stat, collection listings) always
-- see the iRODS spelling.
CREATE OR REPLACE FUNCTION irods_checksum(c text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
  SELECT CASE
    WHEN c ~ '^[0-9a-f]{64}$' THEN 'sha2:' || encode(decode(c, 'hex'), 'base64')
    ELSE COALESCE(c, '')
  END
$$;
