CREATE TABLE IF NOT EXISTS proxy_profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    type TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    has_auth INTEGER NOT NULL DEFAULT 0,
    auth_enc BLOB,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_test_status TEXT,
    last_test_latency_ms INTEGER,
    last_exit_ip TEXT,
    last_exit_country TEXT,
    last_test_error TEXT,
    last_tested_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_proxy_profiles_enabled ON proxy_profiles(enabled);
