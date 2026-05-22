package de.addereum.bagofhoney;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import com.maxmind.geoip2.DatabaseReader;
import com.maxmind.geoip2.model.CityResponse;
import com.maxmind.geoip2.model.AsnResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.net.InetAddress;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.ZonedDateTime;

public class DBLogger {
    private static final Logger log = LoggerFactory.getLogger(DBLogger.class);
    private final HikariDataSource ds;
    private final Notifier notifier;
    private DatabaseReader cityDb;
    private DatabaseReader asnDb;

    public DBLogger(String jdbcUrl, String dbUser, String dbPass) {
        HikariConfig cfg = new HikariConfig();
        cfg.setJdbcUrl(jdbcUrl);
        cfg.setUsername(dbUser);
        cfg.setPassword(dbPass);
        cfg.setMaximumPoolSize(10);
        this.ds = new HikariDataSource(cfg);
        this.notifier = new Notifier();

        try {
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
    }

    public Notifier getNotifier() {
        return notifier;
    }

    private static class GeoInfo {
        String country;
        String city;
        String isp;
    }

    private GeoInfo lookupGeo(String ip) {
        GeoInfo info = new GeoInfo();
        try {
            InetAddress ipAddress = InetAddress.getByName(ip);
            if (cityDb != null) {
                CityResponse r = cityDb.city(ipAddress);
                info.country = r.getCountry().getName();
                info.city = r.getCity().getName();
            }
            if (asnDb != null) {
                AsnResponse r = asnDb.asn(ipAddress);
                info.isp = r.getAutonomousSystemOrganization();
            }
        } catch (Exception ignored) {
            // Unroutable IP or not found
        }
        return info;
    }

    public void logAuthAttempt(String protocol, String clientIp, int clientPort, String username, String password, String banner) {
        String u = truncate(username, 64);
        String p = truncate(password, 128);
        String b = truncate(banner, 200);
        String fullText = String.format("USER='%s' PASS='%s' BANNER='%s'", username, password, banner);
        GeoInfo geo = lookupGeo(clientIp);

        log.info("{} auth attempt from {}:{} user='{}' pass='{}' banner='{}' [{}, {}]",
                protocol, clientIp, clientPort, u, p, b, geo.country, geo.isp);
        
        notifier.addAlert(String.format("🔐 [%s AUTH] %s:%d - User: '%s' Pass: '%s' (%s, %s)", protocol, clientIp, clientPort, u, p, geo.country, geo.isp));

        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO auth_attempts(src_ip, src_port, username, password, client_banner, fulltext, protocol, country, city, isp, ts) VALUES (?::inet,?,?,?,?,?,?,?,?,?,now())")) {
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
            ps.executeUpdate();
        } catch (Exception e) {
            log.debug("DB insert auth_attempts failed: {}", e.toString());
        }
    }

    public void logSshCommand(String protocol, String clientIp, int clientPort, String command) {
        log.info("[{} CMD] {}:{} -> '{}'", protocol, clientIp, clientPort, command);
        GeoInfo geo = lookupGeo(clientIp);

        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO ssh_commands(src_ip, src_port, command, protocol, country, city, isp, ts) VALUES (?::inet,?,?,?,?,?,?,now())")) {
            ps.setString(1, clientIp);
            ps.setInt(2, clientPort);
            ps.setString(3, command);
            ps.setString(4, protocol);
            ps.setString(5, geo.country);
            ps.setString(6, geo.city);
            ps.setString(7, geo.isp);
            ps.executeUpdate();
        } catch (Exception e) {
            log.debug("DB insert ssh_commands failed: {}", e.toString());
        }
    }

    public void logUdpPayload(String clientIp, int clientPort, int dstPort, byte[] payload) {
        String payloadText = new String(payload, java.nio.charset.StandardCharsets.UTF_8);
        String payloadHex = bytesToHex(payload);
        GeoInfo geo = lookupGeo(clientIp);

        log.info("[UDP] {}:{} -> {} bytes: {}", clientIp, clientPort, payload.length, truncate(payloadText, 200));

        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO udp_payloads(src_ip, src_port, dst_port, payload_length, payload_text, payload_hex, country, city, isp, ts) VALUES (?::inet,?,?,?,?,?,?,?,?,now())")) {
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
        } catch (Exception e) {
            log.debug("DB insert udp_payloads failed: {}", e.toString());
        }
    }

    public void logTcpPayload(String clientIp, int clientPort, int dstPort, byte[] payload) {
        String payloadText = new String(payload, java.nio.charset.StandardCharsets.UTF_8);
        String payloadHex = bytesToHex(payload);
        GeoInfo geo = lookupGeo(clientIp);

        log.info("[TCP] {}:{} -> {} bytes: {}", clientIp, clientPort, payload.length, truncate(payloadText, 200));

        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO tcp_payloads(src_ip, src_port, dst_port, payload_length, payload_text, payload_hex, country, city, isp, ts) VALUES (?::inet,?,?,?,?,?,?,?,?,now())")) {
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
        } catch (Exception e) {
            log.debug("DB insert tcp_payloads failed: {}", e.toString());
        }
    }

    public void logMalwareDownload(String clientIp, String url, String fileName, byte[] fileBlob) {
        try (Connection c = ds.getConnection();
             PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO malware_downloads(src_ip, url, file_name, file_size, file_blob, ts) VALUES (?::inet,?,?,?,?,now())")) {
            ps.setString(1, clientIp);
            ps.setString(2, url);
            ps.setString(3, fileName);
            ps.setInt(4, fileBlob.length);
            ps.setBytes(5, fileBlob);
            ps.executeUpdate();
            log.info("Saved malware blob for url {} ({} bytes)", url, fileBlob.length);
        } catch (Exception e) {
            log.debug("DB insert malware_downloads failed: {}", e.toString());
        }
    }

    public void close() {
        if (notifier != null) notifier.stop();
        if (ds != null) ds.close();
        try { if (cityDb != null) cityDb.close(); } catch (Exception ignored) {}
        try { if (asnDb != null) asnDb.close(); } catch (Exception ignored) {}
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return "";
        return s.length() > maxLen ? s.substring(0, maxLen) + "..." : s;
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
