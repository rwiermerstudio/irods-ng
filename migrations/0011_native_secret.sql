-- Opt-in (RODS_NATIVE_PASSWORDS) encrypted password secret for iRODS native authentication.
ALTER TABLE principals ADD COLUMN IF NOT EXISTS native_secret BYTEA;
