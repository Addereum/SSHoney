CREATE TABLE IF NOT EXISTS auth_attempts (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL,
    src_port INTEGER CHECK (src_port >= 0),
    username TEXT,
    password TEXT,
    client_banner TEXT,
    fulltext TEXT,
    protocol TEXT DEFAULT 'SSH',
    country TEXT,
    city TEXT,
    isp TEXT,
    ts TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ssh_commands (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL,
    src_port INTEGER CHECK (src_port >= 0),
    command TEXT,
    protocol TEXT DEFAULT 'SSH',
    country TEXT,
    city TEXT,
    isp TEXT,
    ts TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS udp_payloads (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL,
    src_port INTEGER CHECK (src_port >= 0),
    dst_port INTEGER CHECK (dst_port >= 0),
    payload_length INTEGER,
    payload_text TEXT,
    payload_hex TEXT,
    country TEXT,
    city TEXT,
    isp TEXT,
    ts TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tcp_payloads (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL,
    src_port INTEGER CHECK (src_port >= 0),
    dst_port INTEGER CHECK (dst_port >= 0),
    payload_length INTEGER,
    payload_text TEXT,
    payload_hex TEXT,
    country TEXT,
    city TEXT,
    isp TEXT,
    ts TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS malware_downloads (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL,
    url TEXT,
    file_name TEXT,
    file_size INTEGER,
    file_blob BYTEA,
    ts TIMESTAMPTZ DEFAULT NOW()
);

-- optional indexes
CREATE INDEX IF NOT EXISTS idx_auth_src_ip ON auth_attempts (src_ip);
CREATE INDEX IF NOT EXISTS idx_auth_ts ON auth_attempts (ts);
CREATE INDEX IF NOT EXISTS idx_ssh_cmd_ts ON ssh_commands (ts);
CREATE INDEX IF NOT EXISTS idx_udp_ts ON udp_payloads (ts);
CREATE INDEX IF NOT EXISTS idx_tcp_ts ON tcp_payloads (ts);
CREATE INDEX IF NOT EXISTS idx_malware_ts ON malware_downloads (ts);
