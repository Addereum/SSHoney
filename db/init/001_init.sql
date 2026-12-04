CREATE TABLE IF NOT EXISTS sessions (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL,
    src_port INTEGER CHECK (src_port >= 0),
    protocol TEXT NOT NULL,
    username TEXT,
    command_count INTEGER DEFAULT 0,
    started_at TIMESTAMPTZ DEFAULT NOW(),
    ended_at TIMESTAMPTZ
);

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
    session_id BIGINT DEFAULT 0,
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
    session_id BIGINT DEFAULT 0,
    ts TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS http_requests (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL,
    src_port INTEGER CHECK (src_port >= 0),
    method TEXT,
    path TEXT,
    query TEXT,
    user_agent TEXT,
    body TEXT,
    country TEXT,
    city TEXT,
    isp TEXT,
    ts TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS file_uploads (
    id SERIAL PRIMARY KEY,
    src_ip INET NOT NULL,
    file_name TEXT,
    file_size BIGINT,
    file_blob BYTEA,
    sha256 TEXT,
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
    sha256 TEXT,
    country TEXT,
    city TEXT,
    isp TEXT,
    ts TIMESTAMPTZ DEFAULT NOW()
);

-- optional indexes
CREATE INDEX IF NOT EXISTS idx_auth_src_ip ON auth_attempts (src_ip);
CREATE INDEX IF NOT EXISTS idx_auth_ts ON auth_attempts (ts);
CREATE INDEX IF NOT EXISTS idx_ssh_cmd_ts ON ssh_commands (ts);
CREATE INDEX IF NOT EXISTS idx_ssh_cmd_session ON ssh_commands (session_id);
CREATE INDEX IF NOT EXISTS idx_http_ts ON http_requests (ts);
CREATE INDEX IF NOT EXISTS idx_http_path ON http_requests (path);
CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions (src_ip);
CREATE INDEX IF NOT EXISTS idx_sessions_ts ON sessions (started_at);
CREATE INDEX IF NOT EXISTS idx_udp_ts ON udp_payloads (ts);
CREATE INDEX IF NOT EXISTS idx_tcp_ts ON tcp_payloads (ts);
CREATE INDEX IF NOT EXISTS idx_malware_ts ON malware_downloads (ts);
CREATE INDEX IF NOT EXISTS idx_malware_sha ON malware_downloads (sha256);
CREATE INDEX IF NOT EXISTS idx_uploads_ts ON file_uploads (ts);
CREATE INDEX IF NOT EXISTS idx_uploads_sha ON file_uploads (sha256);

-- SSH public key fingerprints
ALTER TABLE auth_attempts ADD COLUMN IF NOT EXISTS key_fingerprint TEXT;

-- Full interactive session transcripts (SSH/Telnet)
CREATE TABLE IF NOT EXISTS session_transcripts (
    id SERIAL PRIMARY KEY,
    session_id BIGINT,
    src_ip INET,
    protocol TEXT,
    transcript TEXT,
    ts TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_transcripts_ts ON session_transcripts (ts);
CREATE INDEX IF NOT EXISTS idx_transcripts_session ON session_transcripts (session_id);
