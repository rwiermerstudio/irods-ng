-- PAM temporary passwords for the iRODS native auth step (see crates/rods-ctrl/src/pam_temp.rs).
-- No secret is stored: the temporary password is an HMAC of the nonce under a key derived
-- from the rods-ctrl signing key, so a catalog dump does not reveal usable credentials.
CREATE TABLE IF NOT EXISTS auth_temp_passwords (
    nonce BYTEA PRIMARY KEY,
    principal_id UUID NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS auth_temp_passwords_principal_expiry
    ON auth_temp_passwords (principal_id, expires_at);
