CREATE TABLE IF NOT EXISTS cloud_accounts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    provider_type TEXT NOT NULL,
    proxy_id TEXT,
    credentials_enc BLOB NOT NULL,
    scope_json TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_sync_status TEXT,
    last_sync_error TEXT,
    last_synced_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (proxy_id) REFERENCES proxy_profiles(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS server_instances (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    provider_type TEXT NOT NULL,
    resource_kind TEXT NOT NULL,
    remote_id TEXT NOT NULL,
    name TEXT NOT NULL,
    hostname TEXT,
    status TEXT NOT NULL,
    region TEXT,
    cpu_cores INTEGER,
    memory_mib INTEGER,
    disk_gib INTEGER,
    os_name TEXT,
    ipv4_public TEXT,
    ipv6_public TEXT,
    ipv4_private TEXT,
    country_code TEXT,
    security_group_ids_json TEXT,
    ext_json TEXT,
    synced_at INTEGER NOT NULL,
    UNIQUE(account_id, resource_kind, remote_id),
    FOREIGN KEY (account_id) REFERENCES cloud_accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_server_instances_account ON server_instances(account_id);

CREATE TABLE IF NOT EXISTS security_groups (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    provider_type TEXT NOT NULL,
    resource_kind TEXT NOT NULL,
    remote_id TEXT NOT NULL,
    name TEXT NOT NULL,
    region TEXT,
    description TEXT,
    default_inbound_policy TEXT,
    default_outbound_policy TEXT,
    rules_json TEXT NOT NULL,
    bound_server_ids_json TEXT,
    synced_at INTEGER NOT NULL,
    UNIQUE(account_id, resource_kind, remote_id),
    FOREIGN KEY (account_id) REFERENCES cloud_accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_security_groups_account ON security_groups(account_id);

CREATE TABLE IF NOT EXISTS rule_presets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    builtin INTEGER NOT NULL DEFAULT 0,
    rules_template_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO rule_presets (id, name, description, builtin, rules_template_json, created_at, updated_at) VALUES
(
    'preset-web-standard',
    'Web 标准服务 (80 / 443)',
    '放行 HTTP 80 与 HTTPS 443 入站访问',
    1,
    '[{"direction":"inbound","action":"allow","protocol":"tcp","portRange":"80","cidr":"0.0.0.0/0","priority":1,"description":"HTTP"},{"direction":"inbound","action":"allow","protocol":"tcp","portRange":"443","cidr":"0.0.0.0/0","priority":1,"description":"HTTPS"}]',
    1700000000000,
    1700000000000
),
(
    'preset-ssh-22',
    'SSH 远程管理 (22)',
    '放行 TCP 22 端口，建议应用时替换为当前公网出口 IP',
    1,
    '[{"direction":"inbound","action":"allow","protocol":"tcp","portRange":"22","cidr":"0.0.0.0/0","priority":1,"description":"SSH"}]',
    1700000000000,
    1700000000000
),
(
    'preset-icmp-ping',
    'ICMP Ping 放行',
    '允许 ICMP Ping 探测包入站',
    1,
    '[{"direction":"inbound","action":"allow","protocol":"icmp","portRange":"all","cidr":"0.0.0.0/0","priority":1,"description":"ICMP Ping"}]',
    1700000000000,
    1700000000000
),
(
    'preset-rdp-3389',
    'RDP 远程桌面 (3389)',
    '放行 Windows 远程桌面 TCP 3389 端口，建议限定来源 IP',
    1,
    '[{"direction":"inbound","action":"allow","protocol":"tcp","portRange":"3389","cidr":"0.0.0.0/0","priority":1,"description":"RDP"}]',
    1700000000000,
    1700000000000
);
