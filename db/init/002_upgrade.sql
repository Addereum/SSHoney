-- 002_upgrade.sql — idempotent schema upgrade for existing databases.
-- Fresh volumes already get this via 001_init.sql; for existing volumes run
-- this file once manually:
--   docker exec -i bagofhoney-db psql -U honey -d honey < db/init/002_upgrade.sql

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

ALTER TABLE auth_attempts ADD COLUMN IF NOT EXISTS session_id BIGINT DEFAULT 0;
ALTER TABLE ssh_commands ADD COLUMN IF NOT EXISTS session_id BIGINT DEFAULT 0;
ALTER TABLE malware_downloads ADD COLUMN IF NOT EXISTS sha256 TEXT;
ALTER TABLE malware_downloads ADD COLUMN IF NOT EXISTS country TEXT;
ALTER TABLE malware_downloads ADD COLUMN IF NOT EXISTS city TEXT;
ALTER TABLE malware_downloads ADD COLUMN IF NOT EXISTS isp TEXT;

CREATE INDEX IF NOT EXISTS idx_ssh_cmd_session ON ssh_commands (session_id);
CREATE INDEX IF NOT EXISTS idx_http_ts ON http_requests (ts);
CREATE INDEX IF NOT EXISTS idx_http_path ON http_requests (path);
CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions (src_ip);
CREATE INDEX IF NOT EXISTS idx_sessions_ts ON sessions (started_at);
CREATE INDEX IF NOT EXISTS idx_malware_sha ON malware_downloads (sha256);
CREATE INDEX IF NOT EXISTS idx_uploads_ts ON file_uploads (ts);
CREATE INDEX IF NOT EXISTS idx_uploads_sha ON file_uploads (sha256);

-- v1.9: SSH public key fingerprints + full session transcripts
ALTER TABLE auth_attempts ADD COLUMN IF NOT EXISTS key_fingerprint TEXT;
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
