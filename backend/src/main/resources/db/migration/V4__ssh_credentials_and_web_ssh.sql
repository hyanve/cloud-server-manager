CREATE TABLE IF NOT EXISTS ssh_credentials (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    auth_type TEXT NOT NULL,
    default_username TEXT,
    secret_enc BLOB NOT NULL,
    public_key TEXT,
    key_algorithm TEXT,
    fingerprint TEXT,
    description TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

ALTER TABLE server_instances ADD COLUMN ssh_host_override TEXT;
ALTER TABLE server_instances ADD COLUMN ssh_port INTEGER NOT NULL DEFAULT 22;
ALTER TABLE server_instances ADD COLUMN ssh_username TEXT NOT NULL DEFAULT 'root';
ALTER TABLE server_instances ADD COLUMN ssh_credential_id TEXT;
ALTER TABLE server_instances ADD COLUMN ssh_proxy_id TEXT;
ALTER TABLE server_instances ADD COLUMN ssh_host_key_fingerprint TEXT;
