package de.addereum.bagofhoney;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import com.maxmind.geoip2.DatabaseReader;
import com.maxmind.geoip2.model.CityResponse;
import com.maxmind.geoip2.model.AsnResponse;
import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.security.LogSanitizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.net.InetAddress;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class DBLogger {
    private static final Logger log = LoggerFactory.getLogger(DBLogger.class);

    /** Payloads larger than this only store length + text, not hex. */
    private static final int MAX_HEX_BYTES = 512;
    /** Maximum attacker-visible field lengths. */
    private static final int MAX_CMD_LEN = 512;

    private final HikariDataSource ds;
    private final Notifier notifier;
    private DatabaseReader cityDb;
    private DatabaseReader asnDb;
    private final ScheduledExecutorService scheduler;

    /** Retry buffer for inserts that failed because the DB was unreachable. */
    private final LinkedBlockingQueue<Runnable> retryQueue = new LinkedBlockingQueue<>(20_000);
    private volatile boolean running = true;

    /** Circuit breaker: while the DB just failed, skip the (blocking) pool and queue directly. */
    private static final long BREAKER_COOLDOWN_MS = 5_000;
    private volatile long lastDbFailureAt = 0;

    /**
     * IPs whose traffic is never logged (HONEY_IGNORE_IPS, comma-separated).
     * Lets the operator test the honeypot without polluting the dataset.
     * Connections are still accepted and answered normally.
     */
    private static final Set<String> IGNORED_IPS = loadIgnoredIps();

    private static Set<String> loadIgnoredIps() {
        String raw = System.getenv("HONEY_IGNORE_IPS");
        if (raw == null || raw.isBlank()) return Set.of();
        return Set.of(raw.trim().split("\\s*,\\s*"));
    }

    private static boolean ignored(String ip) {
        return ip != null && IGNORED_IPS.contains(ip);
    }

    /** Small LRU cache so GeoIP lookups run once per attacker IP, not per command. */
    private final Map<String, GeoInfo> geoCache = new LinkedHashMap<>(64, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, GeoInfo> eldest) {
            return size() > 4096;
        }
    };

    private static class GeoInfo {
        final String country;
        final String city;
        final String isp;
        GeoInfo(String country, String city, String isp) {
            this.country = country; this.city = city; this.isp = isp;
        }
    }

    public DBLogger(String jdbcUrl, String dbUser, String dbPass) {
        HikariConfig cfg = new HikariConfig();
        cfg.setJdbcUrl(jdbcUrl);
        cfg.setUsername(dbUser);
        cfg.setPassword(dbPass);
        cfg.setMaximumPoolSize(10);
        cfg.setConnectionTimeout(5000);
        cfg.setInitializationFailTimeout(-1); // don't crash at boot if DB is briefly down
        this.ds = new HikariDataSource(cfg);
        this.notifier = new Notifier();
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "DB-Maintenance");
            t.setDaemon(true);
            return t;
        });

        loadGeoDbs();

        // Retry thread: re-inserts everything that failed while the DB was down
        Thread retry = new Thread(this::retryLoop, "DB-Retry");
        retry.setDaemon(true);
        retry.start();

        // Retention: daily cleanup of old rows so the DB does not grow forever
        int retentionDays = envInt("HONEY_RETENTION_DAYS", 90);
        scheduler.scheduleAtFixedRate(() -> runRetention(retentionDays), 1, 24, TimeUnit.HOURS);
    }

    private static int envInt(String name, int def) {
        try {
            String v = System.getenv(name);
            return v == null || v.isBlank() ? def : Math.max(1, Integer.parseInt(v.trim()));
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private void loadGeoDbs() {
        try {
            closeGeoReaders();
            File cityFile = new File("/data/GeoLite2-City.mmdb");
            if (cityFile.exists()) {
                this.cityDb = new DatabaseReader.Builder(cityFile).build();
                log.info("GeoLite2-City loaded successfully.");
            }
            File asnFile = new File("/data/GeoLite2-ASN.mmdb");
            if (asnFile.exists()) {
                this.asnDb = new DatabaseReader.Builder(asnFile).build();
                log.info("GeoLite2-ASN loaded successfully.");
            }
        } catch (Exception e) {
            log.error("Failed to load GeoIP databases: {}", e.getMessage());
        }
        // Auto-download: if databases are missing/stale and a license key is set,
        // fetch fresh GeoLite2 files in the background and reload them.
        de.addereum.bagofhoney.geoip.GeoIpUpdater.schedule(
                this::loadGeoDbs, cityDb == null || asnDb == null);
    }

    private void closeGeoReaders() {
        try { if (cityDb != null) cityDb.close(); } catch (Exception ignored) {}
        try { if (asnDb != null) asnDb.close(); } catch (Exception ignored) {}
        cityDb = null;
        asnDb = null;
    }

    public Notifier getNotifier() {
        return notifier;
    }

    private GeoInfo lookupGeo(String ip) {
        if (ip == null || ip.isBlank()) return new GeoInfo(null, null, null);
        synchronized (geoCache) {
            GeoInfo cached = geoCache.get(ip);
            if (cached != null) return cached;
        }
        GeoInfo info;
        try {
            InetAddress ipAddress = InetAddress.getByName(ip);
            String country = null, city = null, isp = null;
            if (cityDb != null) {
                try {
                    CityResponse r = cityDb.city(ipAddress);
                    country = r.getCountry().getName();
                    city = r.getCity().getName();
                } catch (Exception ignored) { }
            }
            if (asnDb != null) {
                try {
                    AsnResponse r = asnDb.asn(ipAddress);
                    isp = r.getAutonomousSystemOrganization();
                } catch (Exception ignored) { }
            }
            info = new GeoInfo(country, city, isp);
        } catch (Exception e) {
            info = new GeoInfo(null, null, null);
        }
        synchronized (geoCache) {
            geoCache.put(ip, info);
        }
        return info;
    }

    // ------------------------------------------------------------------
    // Sessions
    // ------------------------------------------------------------------

    /** Registers an interactive session and returns its DB id (0 on failure). */
    public long startSession(String protocol, String clientIp, int clientPort, String username) {
        if (System.currentTimeMillis() - lastDbFailureAt < BREAKER_COOLDOWN_MS) {
            return 0; // DB currently down: don't block the shell startup
        }
        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO sessions(src_ip, src_port, protocol, username) VALUES (?::inet,?,?,?) RETURNING id")) {
            ps.setString(1, clientIp);
            ps.setInt(2, clientPort);
            ps.setString(3, protocol);
            ps.setString(4, LogSanitizer.cleanTruncate(username, 64));
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    Metrics.inc("bagofhoney_sessions_total");
                    return rs.getLong(1);
                }
            }
        } catch (Exception e) {
            log.debug("DB startSession failed: {}", e.toString());
        }
        return 0;
    }

    public void endSession(long sessionId, int commandCount) {
        if (sessionId <= 0) return;
        if (System.currentTimeMillis() - lastDbFailureAt < BREAKER_COOLDOWN_MS) return;
        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "UPDATE sessions SET ended_at = now(), command_count = ? WHERE id = ?")) {
            ps.setInt(1, commandCount);
            ps.setLong(2, sessionId);
            ps.executeUpdate();
        } catch (Exception e) {
            log.debug("DB endSession failed: {}", e.toString());
        }
    }

    // ------------------------------------------------------------------
    // Auth attempts
    // ------------------------------------------------------------------

    public void logAuthAttempt(String protocol, String clientIp, int clientPort,
                               String username, String password, String banner) {
        logAuthAttempt(protocol, clientIp, clientPort, username, password, banner, 0);
    }

    public void logAuthAttempt(String protocol, String clientIp, int clientPort,
                               String username, String password, String banner, long sessionId) {
        logAuthAttempt(protocol, clientIp, clientPort, username, password, banner, sessionId, null);
    }

    public void logAuthAttempt(String protocol, String clientIp, int clientPort,
                               String username, String password, String banner, long sessionId, String keyFingerprint) {
        if (ignored(clientIp)) return;
        String u = LogSanitizer.cleanTruncate(username, 64);
        String p = LogSanitizer.cleanTruncate(password, 128);
        String b = LogSanitizer.cleanTruncate(banner, 200);
        String kf = LogSanitizer.cleanTruncate(keyFingerprint, 128);
        String fullText = String.format("USER='%s' PASS='%s' BANNER='%s'%s", u, p, b,
                kf.isEmpty() ? "" : " KEY='" + kf + "'");
        GeoInfo geo = lookupGeo(clientIp);

        log.info("{} auth attempt from {}:{} user='{}' pass='{}' banner='{}'{} [{}, {}]",
                protocol, LogSanitizer.clean(clientIp), clientPort, u, p, b,
                kf.isEmpty() ? "" : " key='" + kf + "'", geo.country, geo.isp);

        notifier.addAlert(String.format("🔐 [%s AUTH] %s:%d - User: '%s' Pass: '%s'%s (%s, %s)",
                protocol, LogSanitizer.clean(clientIp), clientPort, u, p,
                kf.isEmpty() ? "" : " Key: " + kf, geo.country, geo.isp));
        Metrics.inc("bagofhoney_auth_attempts_total", "protocol", protocol);

        executeWithRetry("auth_attempts", c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO auth_attempts(src_ip, src_port, username, password, client_banner, fulltext, protocol, country, city, isp, session_id, key_fingerprint) "
                  + "VALUES (?::inet,?,?,?,?,?,?,?,?,?,?,?)")) {
                ps.setString(1, clientIp);
                ps.setInt(2, clientPort);
                ps.setString(3, u);
                ps.setString(4, p);
                ps.setString(5, b);
                ps.setString(6, fullText);
                ps.setString(7, protocol);
                ps.setString(8, geo.country);
                ps.setString(9, geo.city);
                ps.setString(10, geo.isp);
                ps.setLong(11, sessionId);
                if (kf.isEmpty()) ps.setNull(12, java.sql.Types.VARCHAR);
                else ps.setString(12, kf);
                ps.executeUpdate();
            }
            return null;
        });
    }

    /** Full interactive session transcript (commands + outputs), capped in size. */
    public void logTranscript(long sessionId, String clientIp, String protocol, String transcript) {
        if (ignored(clientIp)) return;
        if (sessionId <= 0 || transcript == null || transcript.isBlank()) return;
        String t = LogSanitizer.clean(transcript);
        if (t.length() > 512_000) t = t.substring(t.length() - 512_000); // keep the tail
        final String text = t;
        executeWithRetry("session_transcripts", c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO session_transcripts(session_id, src_ip, protocol, transcript) VALUES (?,?,?,?)")) {
                ps.setLong(1, sessionId);
                ps.setString(2, clientIp);
                ps.setString(3, protocol);
                ps.setString(4, text);
                ps.executeUpdate();
            }
            return null;
        });
        Metrics.inc("bagofhoney_transcripts_total", "protocol", protocol);
    }

    // ------------------------------------------------------------------
    // Shell commands
    // ------------------------------------------------------------------

    public void logSshCommand(String protocol, String clientIp, int clientPort, String command, long sessionId) {
        if (ignored(clientIp)) return;
        String cmd = LogSanitizer.cleanTruncate(command, MAX_CMD_LEN);
        log.info("[{} CMD] {}:{} -> '{}'", protocol, LogSanitizer.clean(clientIp), clientPort, cmd);
        Metrics.inc("bagofhoney_commands_total", "protocol", protocol);
        GeoInfo geo = lookupGeo(clientIp);

        executeWithRetry("ssh_commands", c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO ssh_commands(src_ip, src_port, command, protocol, country, city, isp, session_id) VALUES (?::inet,?,?,?,?,?,?,?)")) {
                ps.setString(1, clientIp);
                ps.setInt(2, clientPort);
                ps.setString(3, cmd);
                ps.setString(4, protocol);
                ps.setString(5, geo.country);
                ps.setString(6, geo.city);
                ps.setString(7, geo.isp);
                ps.setLong(8, sessionId);
                ps.executeUpdate();
            }
            return null;
        });
    }

    /** Backwards compatible overload. */
    public void logSshCommand(String protocol, String clientIp, int clientPort, String command) {
        logSshCommand(protocol, clientIp, clientPort, command, 0);
    }

    // ------------------------------------------------------------------
    // Payloads (TCP + UDP share one code path)
    // ------------------------------------------------------------------

    public void logPayload(String table, String clientIp, int clientPort, int dstPort, byte[] payload) {
        if (ignored(clientIp)) return;
        String payloadText = LogSanitizer.cleanTruncate(
                new String(payload, java.nio.charset.StandardCharsets.UTF_8), 1024);
        String payloadHex = payload.length <= MAX_HEX_BYTES ? DBLogger.bytesToHex(payload) : null;
        GeoInfo geo = lookupGeo(clientIp);

        log.info("[{}] {}:{} -> {} bytes: {}", table.toUpperCase(), LogSanitizer.clean(clientIp), clientPort, payload.length, payloadText);
        Metrics.inc("bagofhoney_" + table.toLowerCase() + "_payloads_total");

        executeWithRetry(table, c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO " + table + "(src_ip, src_port, dst_port, payload_length, payload_text, payload_hex, country, city, isp) VALUES (?::inet,?,?,?,?,?,?,?,?)")) {
                ps.setString(1, clientIp);
                ps.setInt(2, clientPort);
                ps.setInt(3, dstPort);
                ps.setInt(4, payload.length);
                ps.setString(5, payloadText);
                ps.setString(6, payloadHex);
                ps.setString(7, geo.country);
                ps.setString(8, geo.city);
                ps.setString(9, geo.isp);
                ps.executeUpdate();
            }
            return null;
        });
    }

    public void logUdpPayload(String clientIp, int clientPort, int dstPort, byte[] payload) {
        logPayload("udp_payloads", clientIp, clientPort, dstPort, payload);
    }

    public void logTcpPayload(String clientIp, int clientPort, int dstPort, byte[] payload) {
        logPayload("tcp_payloads", clientIp, clientPort, dstPort, payload);
    }

    // ------------------------------------------------------------------
    // HTTP requests
    // ------------------------------------------------------------------

    public void logHttp(String clientIp, int clientPort, String method, String path,
                        String query, String userAgent, String body) {
        if (ignored(clientIp)) return;
        GeoInfo geo = lookupGeo(clientIp);
        executeWithRetry("http_requests", c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO http_requests(src_ip, src_port, method, path, query, user_agent, body, country, city, isp) VALUES (?::inet,?,?,?,?,?,?,?,?,?)")) {
                ps.setString(1, clientIp);
                ps.setInt(2, clientPort);
                ps.setString(3, LogSanitizer.cleanTruncate(method, 16));
                ps.setString(4, LogSanitizer.cleanTruncate(path, 512));
                ps.setString(5, LogSanitizer.cleanTruncate(query, 1024));
                ps.setString(6, LogSanitizer.cleanTruncate(userAgent, 256));
                ps.setString(7, LogSanitizer.cleanTruncate(body, 4096));
                ps.setString(8, geo.country);
                ps.setString(9, geo.city);
                ps.setString(10, geo.isp);
                ps.executeUpdate();
            }
            return null;
        });
    }

    // ------------------------------------------------------------------
    // Malware
    // ------------------------------------------------------------------

    public void logMalwareDownload(String clientIp, String url, String fileName, String sha256, byte[] fileBlob) {
        if (ignored(clientIp)) return;
        GeoInfo geo = lookupGeo(clientIp);
        executeWithRetry("malware_downloads", c -> {
            // Deduplicate binary blob by sha256 so repeated drops of the same sample
            // still record every attacker IP/URL/timestamp without bloating Postgres.
            boolean blobAlreadyStored = false;
            if (sha256 != null && !sha256.isEmpty()) {
                try (PreparedStatement check = c.prepareStatement(
                        "SELECT 1 FROM malware_downloads WHERE sha256 = ? AND file_blob IS NOT NULL LIMIT 1")) {
                    check.setString(1, sha256);
                    try (ResultSet rs = check.executeQuery()) {
                        blobAlreadyStored = rs.next();
                    }
                }
            }
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO malware_downloads(src_ip, url, file_name, file_size, file_blob, sha256, country, city, isp) VALUES (?::inet,?,?,?,?,?,?,?,?)")) {
                ps.setString(1, clientIp);
                ps.setString(2, LogSanitizer.cleanTruncate(url, 2048));
                ps.setString(3, LogSanitizer.cleanTruncate(fileName, 255));
                ps.setInt(4, fileBlob != null ? fileBlob.length : 0);
                if (blobAlreadyStored || fileBlob == null) {
                    ps.setNull(5, java.sql.Types.BINARY);
                } else {
                    ps.setBytes(5, fileBlob);
                }
                ps.setString(6, sha256);
                ps.setString(7, geo.country);
                ps.setString(8, geo.city);
                ps.setString(9, geo.isp);
                ps.executeUpdate();
            }
            return null;
        });
        log.info("Logged malware download for url {} ({} bytes, sha256={})",
                url, fileBlob != null ? fileBlob.length : 0, sha256);
    }

    /** SFTP/SCP uploads by attackers. */
    public void logFileUpload(String clientIp, String fileName, long fileSize, byte[] content) {
        if (ignored(clientIp)) return;
        GeoInfo geo = lookupGeo(clientIp);
        String sha256 = content == null ? null : sha256Hex(content);
        executeWithRetry("file_uploads", c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO file_uploads(src_ip, file_name, file_size, file_blob, sha256, country, city, isp) VALUES (?::inet,?,?,?,?,?,?,?)")) {
                ps.setString(1, clientIp);
                ps.setString(2, LogSanitizer.cleanTruncate(fileName, 255));
                ps.setLong(3, fileSize);
                ps.setBytes(4, content);
                ps.setString(5, sha256);
                ps.setString(6, geo.country);
                ps.setString(7, geo.city);
                ps.setString(8, geo.isp);
                ps.executeUpdate();
            }
            return null;
        });
        notifier.addAlert(String.format("📤 [UPLOAD] %s uploaded '%s' (%d bytes, sha256=%s)",
                LogSanitizer.clean(clientIp), LogSanitizer.clean(fileName), fileSize, sha256));
        Metrics.inc("bagofhoney_uploads_total");
        log.info("Captured SFTP/SCP upload '{}' ({} bytes) from {}", fileName, fileSize, clientIp);
    }

    // ------------------------------------------------------------------
    // Retry buffer + retention
    // ------------------------------------------------------------------

    private interface SqlWork {
        Void run(Connection c) throws Exception;
    }

    /**
     * Executes an insert. On failure the work is queued and retried in the
     * background, so a temporary DB outage does not lose attacker data.
     */
    private void executeWithRetry(String table, SqlWork work) {
        // Circuit breaker: don't block on the connection pool right after a failure
        if (System.currentTimeMillis() - lastDbFailureAt < BREAKER_COOLDOWN_MS) {
            enqueueForRetry(table, work);
            return;
        }
        try (Connection c = ds.getConnection()) {
            work.run(c);
            lastDbFailureAt = 0; // breaker reset on success
        } catch (Exception first) {
            lastDbFailureAt = System.currentTimeMillis();
            enqueueForRetry(table, work);
        }
    }

    private void enqueueForRetry(String table, SqlWork work) {
        boolean queued = retryQueue.offer(() -> {
            try (Connection c = ds.getConnection()) {
                work.run(c);
            } catch (Exception e) {
                lastDbFailureAt = System.currentTimeMillis();
                log.debug("DB retry insert {} failed permanently: {}", table, e.toString());
            }
        });
        if (queued) {
            Metrics.inc("bagofhoney_db_retries_total");
        } else {
            log.debug("Retry queue full, dropping {} insert", table);
        }
    }

    private void retryLoop() {
        while (running) {
            try {
                Runnable task = retryQueue.poll(5, TimeUnit.SECONDS);
                if (task != null) {
                    task.run();
                    // Drain slowly so a still-down DB does not spin hot
                    if (!retryQueue.isEmpty()) Thread.sleep(250);
                }
            } catch (InterruptedException e) {
                return;
            } catch (Exception ignored) { }
        }
    }

    private void runRetention(int days) {
        String[] tables = {"auth_attempts", "ssh_commands", "udp_payloads", "tcp_payloads", "http_requests"};
        try (Connection c = ds.getConnection()) {
            for (String t : tables) {
                try (PreparedStatement ps = c.prepareStatement(
                        "DELETE FROM " + t + " WHERE ts < now() - make_interval(days => ?)")) {
                    ps.setInt(1, days);
                    int n = ps.executeUpdate();
                    if (n > 0) log.info("Retention: deleted {} old rows from {}", n, t);
                }
            }
            // sessions uses started_at
            try (PreparedStatement ps = c.prepareStatement(
                    "DELETE FROM sessions WHERE started_at < now() - make_interval(days => ?)")) {
                ps.setInt(1, days);
                int n = ps.executeUpdate();
                if (n > 0) log.info("Retention: deleted {} old rows from sessions", n);
            }
            // Malware is precious: keep it longer (3x retention)
            try (PreparedStatement ps = c.prepareStatement(
                    "DELETE FROM malware_downloads WHERE ts < now() - make_interval(days => ?)")) {
                ps.setInt(1, days * 3);
                ps.executeUpdate();
            }
        } catch (Exception e) {
            log.debug("Retention run failed: {}", e.toString());
        }
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    public static String sha256Hex(byte[] data) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(data);
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    public void close() {
        running = false;
        if (notifier != null) notifier.stop();
        if (scheduler != null) scheduler.shutdownNow();
        if (ds != null) ds.close();
        try { if (cityDb != null) cityDb.close(); } catch (Exception ignored) {}
        try { if (asnDb != null) asnDb.close(); } catch (Exception ignored) {}
    }

    private static final char[] HEX_ARRAY = "0123456789ABCDEF".toCharArray();
    public static String bytesToHex(byte[] bytes) {
        char[] hexChars = new char[bytes.length * 2];
        for (int j = 0; j < bytes.length; j++) {
            int v = bytes[j] & 0xFF;
            hexChars[j * 2] = HEX_ARRAY[v >>> 4];
            hexChars[j * 2 + 1] = HEX_ARRAY[v & 0x0F];
        }
        return new String(hexChars);
    }
}
