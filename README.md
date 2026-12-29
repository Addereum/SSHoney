# 🐝 Bag of Honey

**Bag of Honey** is a lightweight, modern multi-protocol honeypot written in Java. It natively simulates **SSH**, **Telnet**, **TCP**, and **UDP** services to log connection attempts, malicious payloads, and brute-force credentials directly into a robust PostgreSQL database.

## 🌟 Features
- **Realistic SSH & Telnet Interactive Shell**: Mimics an Ubuntu environment, engaging automated brute-force scripts with fake standard responses for common enumeration commands (`whoami`, `id`, `pwd`, etc.) to trap attackers significantly longer.
- **HTTP Honeypot**: Fake admin login page, juicy paths (`.env`, `wp-login.php`, `/actuator/env`, ...) — logged credentials from POST requests land directly in the auth log.
- **SCP & SFTP Capture**: Attacker uploads via SCP/SFTP are redirected into an isolated sandbox, hashed (SHA-256) and stored in the database.
- **Malware Capture**: Automatically intercepts `wget` and `curl` commands executed by the fake shells, safely downloading the payloads and storing them (with SHA-256) as binary blobs in the database — with SSRF protection: URLs resolving to internal/loopback/link-local addresses (incl. cloud metadata `169.254.169.254`) are blocked and alerted.
- **DoS Hardening**: Per-IP and global connection limits (`HONEY_MAX_CONN_PER_IP` / `HONEY_MAX_CONN_TOTAL`), bounded thread pools and a hard session-duration cap (`HONEY_MAX_SESSION_MINUTES`).
- **GeoIP & ASN Enrichment**: Automatically resolves attacker IPs to their Country, City, and ISP/Provider using MaxMind's GeoLite2 databases (with per-IP caching).
- **Prometheus Metrics**: Live counters (auth attempts, commands, malware, SSRF blocks, ...) on `GET /metrics`.
- **Discord / Telegram Webhooks**: Receive batched real-time alerts when attackers brute-force your honeypot, upload files, or trigger malware downloads.
- **TCP & UDP Noise Collection**: Generic listeners efficiently logging payloads, timing, and IP metadata.
- **DB Outage Protection**: Inserts that fail (DB briefly unreachable) are queued and retried automatically — no attacker data lost. A circuit breaker keeps the hot path non-blocking during outages.
- **Automatic Retention**: Logs older than `HONEY_RETENTION_DAYS` (default 90) are cleaned up daily; malware blobs are kept 3x longer.
- **Docker First**: Instantly deploy via `docker-compose` along with a pre-configured database.
- **Adminer Web Panel**: Easily browse, analyze, and export your attacker-logs via the built-in `http://localhost:8080` graphical interface!

---

## 🚀 Quick Start (Docker)

Running Bag of Honey is designed to be completely headache-free.

```bash
# Clone the repository
git clone https://github.com/Addereum/SSHoney.git
cd SSHoney

# Build & spin up the honeypot, the database, and the web panel
docker-compose up -d --build
```

### 🌍 Enabling GeoIP & ASN (Optional but Recommended)
Due to licensing restrictions, the MaxMind GeoIP databases cannot be bundled with the project. To enable GeoIP lookup (Country, City, ISP):
1. Create a free account at [MaxMind](https://www.maxmind.com/en/geolite2/signup).
2. Set `MAXMIND_LICENSE_KEY` in your `.env` — the honeypot then **auto-downloads** GeoLite2-City + GeoLite2-ASN into `data/` and refreshes them weekly. (Alternative: manually place `data/GeoLite2-City.mmdb` and `data/GeoLite2-ASN.mmdb` and restart.)
3. Restart your Docker container. If the files are present, IP lookups will work automatically. If they are missing, the GeoIP database columns will simply remain empty.

### 🔔 Enabling Webhooks
You can receive push notifications to your Discord or Telegram.
1. Copy `.env.example` to `.env` and set your values there (never commit `.env`).
2. Set `HONEY_WEBHOOK_ENABLE=true` and your `HONEY_WEBHOOK_URL`.
3. **Telegram**: point `HONEY_WEBHOOK_URL` at the Telegram Bot API sendMessage URL (`https://api.telegram.org/bot<TOKEN>/sendMessage`) and set `HONEY_TELEGRAM_CHAT_ID` — the format is detected automatically.
Alerts are batched (default 3 minutes) to prevent spam and rate-limits.

### 📲 Self-hosted ntfy watcher commands

The optional server-side watcher in `scripts/bagofhoney-alerts.py` sends one event digest per 30-minute window and polls a separate ntfy control topic on the existing two-minute timer. Configure `NTFY_COMMAND_URL` in the root-only `/opt/ntfy/bagofhoney-alerts.env` file, using a long, randomly generated topic name on the same ntfy server. Do not reuse the normal alert topic and do not commit the control topic value; anyone who knows it can change notification settings.

Add that control topic in the ntfy phone app and publish these messages from its message bar:

- `/status` — report watcher and notification state; this also works directly in the normal `honeypot` topic. Replies are rate-limited to one per five minutes.
- `/alerts on` or `/alerts off` — enable or mute automated event notifications.
- `/digest on` or `/digest off` — enable or mute the 30-minute event digest.
- `/help` — list commands.

The watcher polls commands every two minutes. State-changing commands are accepted only on the private control topic, not on the normal alert topic. Muting does not stop event scanning or database checkpoints; events that occur while muted are not queued for later delivery. Explicit command replies are sent to the normal alert topic.

### ⚙️ Tuning & Hardening (Environment Variables)
| Variable | Default | Description |
|---|---|---|
| `HONEY_MAX_CONN_PER_IP` | `3` | Max simultaneous connections per attacker IP |
| `HONEY_MAX_CONN_TOTAL` | `200` | Global max concurrent connections |
| `HONEY_MAX_SESSION_MINUTES` | `10` | Hard cap for one interactive SSH session |
| `HONEY_RETENTION_DAYS` | `90` | Days to keep logs (malware blobs: 3x) |
| `METRICS_PORT` | `9100` | Prometheus `/metrics` endpoint (0 = off) |
| `HTTP_PORT` | `8081` | HTTP honeypot port |

> Note: the HTTP honeypot lives on port **8081** so it does not collide with the Adminer panel on 8080.

### 💾 Backups
Dump the whole database (including malware blobs) with the bundled script:
```bash
./scripts/backup.sh /var/backups/bagofhoney
```
Run it via cron for automatic daily backups:
```bash
0 4 * * * /opt/bagofhoney/scripts/backup.sh /var/backups/bagofhoney >> /var/log/bagofhoney-backup.log 2>&1
```
Set `HONEY_BACKUP_PASSPHRASE` to AES-256-encrypt the archive, and `HONEY_BACKUP_KEEP_DAYS` (default 14) for backup retention. Each archive gets a `.sha256` checksum.

Restore:
```bash
gunzip -c bagofhoney-YYYYmmdd-HHMMSS.sql.gz | docker exec -i bagofhoney-db psql -U honey -d honey
```

Manual export via Adminer: open `http://localhost:8080`, log in, choose your table/DB → **Export** → format `SQL` + compression `gzip`. (Interactive, not suitable for automation — use the script instead.)

### 🦠 Malware-Blobs archivieren (DB klein halten)
Downloaded malware blobs live in the DB and make full backups slow. Use
`scripts/export_malware.sh` to move them to disk (sha256-named files under
`/data/malware/`), then drop the rows:
```bash
./scripts/export_malware.sh /data/malware --delete
docker exec bagofhoney-db psql -U honey -d honey -c 'VACUUM FULL malware_downloads;'
```
Afterwards full backups are fast again, and `/data/malware/` can be
rsynced/backed up like any other directory.

### 🔄 Upgrading an existing installation
The DB schema is created automatically on fresh volumes. If you already have data, apply the idempotent migration once:
```bash
docker exec -i bagofhoney-db psql -U honey -d honey < db/init/002_upgrade.sql
```

### 📊 Prometheus Metrics
Scrape `http://<host>:9100/metrics` — counters include `bagofhoney_auth_attempts_total`, `bagofhoney_commands_total`, `bagofhoney_sessions_total`, `bagofhoney_malware_downloads_total`, `bagofhoney_ssrf_blocked_total`, `bagofhoney_uploads_total` and more.

---

### Accessing the Web Panel (Attacker Logs)
Once the containers are running, you can visually inspect all attacker logs without having to fumble with the command line!
1. Open your browser and navigate to **[http://localhost:8080](http://localhost:8080)**
2. Log in using the credentials configured in `.env` (defaults):
   - **System:** `PostgreSQL`
   - **Server:** `db`
   - **Username:** `honey` (or `HONEY_DB_USER` from `.env`)
   - **Password:** `honey` (or `HONEY_DB_PASS` from `.env`)
   - **Database:** `honey`
3. Click on the `auth_attempts`, `ssh_commands`, or `malware_downloads` tables, hit "Select Data", and monitor your traps in real-time!

---

## 🛠 Architecture & Ports

The application opens and listens to the following fake services by default:
- **`2222`** -> Fake SSH Server (traps auth credentials, public-key fingerprints & interactive shell commands)
- **`2323`** -> Fake Telnet Server (simulates legacy IoT brute-force targets)
- **`8081`** -> Fake HTTP server (admin panels, `.env`, juicy paths)
- **`6379`** -> Fake Redis (RESP protocol; traps `CONFIG SET dir`, `SLAVEOF`, `EVAL`, malicious `MODULE LOAD`)
- **`2121`** -> Fake FTP (login creds, `STOR` upload capture; PASV ports `21000-21010`)
- **`2375`** -> Fake Docker Engine API (unauthenticated; alerts on privileged container requests)
- **`3389`** -> Fake RDP server (X.224 handshake; legacy-login credentials from Client Info PDUs)
- **`3306`** -> Fake MySQL 8.0 server (greeting + handshake; logs usernames/passwords/databases)
- **`1080`** -> Fake SOCKS4/5 open proxy (CONNECT/BIND/UDP-ASSOCIATE targets + user/pass auth)
- **`4000`** -> Fake UDP honeypot
- **`5000`** -> Fake TCP honeypot

### 📝 Session Transcripts & Key Fingerprints
Every interactive SSH/Telnet session is recorded as a full transcript (commands + fake outputs) into the `session_transcripts` table. SSH public-key login attempts are logged with the key's SHA-256 fingerprint (`key_fingerprint` in `auth_attempts`), so you can track the same attacker key across sessions. Upgrade existing databases with:

```bash
docker exec -i bagofhoney-db psql -U honey -d honey < db/init/002_upgrade.sql
```

### 📈 Grafana Dashboard
A ready-made dashboard is included: import `grafana/bagofhoney-dashboard.json` into your Grafana instance (Dashboards → Import → upload file → select your Prometheus datasource). It charts auth attempts, commands, sessions, HTTP/Docker/Redis/FTP traffic, SSRF blocks and malware downloads. Point your Prometheus scrape config at the honeypot's `METRICS_PORT` (`/metrics`).

*Security Notice: The underlying PostgreSQL database and the Adminer web panel are **only bound to `localhost` (127.0.0.1)** to safely prevent the public internet from accessing your backend infrastructure!*

---

## 🏗 Source Build (Manual)

If you wish to compile or edit the Java project locally:

1. Ensure **Java 21+** and **Maven 3+** are installed.
2. Run the Maven build command:
   ```bash
   mvn clean package -DskipTests
   ```
3. The standalone JAR will be located at `target/bagofhoney-1.0-SNAPSHOT-shaded.jar`.

## ⚖️ Legal Notice
Use this software **only in controlled environments** you own. Running a honeypot exposed to the public internet may collect sensitive data and could be subject to local privacy laws.

## 📝 License
MIT License - © Addereum
