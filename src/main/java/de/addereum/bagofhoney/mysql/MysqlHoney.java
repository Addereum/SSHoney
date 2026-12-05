package de.addereum.bagofhoney.mysql;

import de.addereum.bagofhoney.DBLogger;
import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.security.ConnectionGuard;
import de.addereum.bagofhoney.security.LogSanitizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Fake MySQL server (TCP 3306). Speaks the classic handshake:
 *  - Server Greeting (protocol 10, mysql 8.0.x, caching_sha2_password capability)
 *  - Client Handshake Response (username + scrambled password) -> logged, then
 *    a generic "Access denied" ERR packet. Brute-force tools see a normal server.
 */
public class MysqlHoney {

    private static final Logger log = LoggerFactory.getLogger(MysqlHoney.class);

    private final DBLogger dbLogger;
    private final ConnectionGuard guard;
    private final ExecutorService executor;
    private volatile boolean running = true;
    private ServerSocket serverSocket;

    private static final byte[] GREETING = buildGreeting();
    private static final byte[] AUTH_SWITCH = buildAuthSwitch();

    private static final char[] KEYSTORE_PASS = "honeypot".toCharArray();
    private volatile javax.net.ssl.SSLContext sslContext;

    private void ensureSslContext() {
        if (sslContext != null) return;
        synchronized (this) {
            if (sslContext != null) return;
            try {
                String ksPath = System.getenv().getOrDefault("BAGOFHONEY_MYSQL_KEYSTORE",
                        "/data/mysql-keystore.p12");
                java.io.File ks = new java.io.File(ksPath);
                if (!ks.exists()) {
                    java.io.File parent = ks.getParentFile();
                    if (parent != null) parent.mkdirs();
                    String keytool = new java.io.File(System.getProperty("java.home"), "bin/keytool")
                            .getAbsolutePath();
                    new ProcessBuilder(keytool, "-genkeypair", "-alias", "mysql",
                            "-keyalg", "RSA", "-keysize", "2048", "-validity", "3650",
                            "-dname", "CN=MySQL Server,O=Bag of Honey",
                            "-storetype", "PKCS12", "-keystore", ksPath, "-storepass", "honeypot")
                            .inheritIO().start().waitFor();
                }
                java.security.KeyStore store = java.security.KeyStore.getInstance("PKCS12");
                try (java.io.InputStream is = new java.io.FileInputStream(ks)) {
                    store.load(is, KEYSTORE_PASS);
                }
                javax.net.ssl.KeyManagerFactory kmf =
                        javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
                kmf.init(store, KEYSTORE_PASS);
                javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLS");
                ctx.init(kmf.getKeyManagers(), null, null);
                sslContext = ctx;
                log.info("MySQL honeypot TLS enabled ({})", ksPath);
            } catch (Exception e) {
                log.warn("MySQL honeypot TLS disabled: {}", e.getMessage());
            }
        }
    }

    public MysqlHoney(DBLogger dbLogger, ConnectionGuard guard) {
        this.dbLogger = dbLogger;
        this.guard = guard;
        this.executor = Executors.newFixedThreadPool(10, r -> {
            Thread t = new Thread(r, "MySQL-Honey");
            t.setDaemon(true);
            return t;
        });
    }

    public void start(int port) {
        ensureSslContext();
        executor.submit(() -> {
            try {
                serverSocket = new ServerSocket(port, 64);
                log.info("MySQL honeypot listening on {}", port);
                while (running) {
                    Socket s = serverSocket.accept();
                    executor.submit(() -> handle(s));
                }
            } catch (Exception e) {
                if (running) log.error("MySQL listener error", e);
            }
        });
    }

    public void stop() {
        running = false;
        try { if (serverSocket != null) serverSocket.close(); } catch (Exception ignored) {}
        executor.shutdownNow();
    }

    private void handle(Socket s) {
        String ip = s.getInetAddress().getHostAddress();
        int port = s.getPort();
        if (!guard.tryAcquire(ip)) {
            Metrics.inc("bagofhoney_ratelimit_rejections_total");
            try { s.close(); } catch (Exception ignored) {}
            return;
        }
        try (s) {
            s.setSoTimeout(30_000);
            InputStream in = new java.io.BufferedInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();

            out.write(GREETING);
            out.flush();
            Metrics.inc("bagofhoney_mysql_connections_total");

            int[] seq = new int[1];
            byte[] resp = readPacket(in, seq);
            if (resp == null) return;

            // CLIENT_SSL: client sent a 32-byte SSLRequest and now waits for the TLS
            // handshake. Upgrade the socket, then read the real handshake response.
            long caps = (resp[0] & 0xFFL) | ((resp[1] & 0xFFL) << 8)
                    | ((resp[2] & 0xFFL) << 16) | ((resp[3] & 0xFFL) << 24);
            if ((caps & 0x0800) != 0 && resp.length == 32 && sslContext != null) {
                try {
                    javax.net.ssl.SSLSocket ssl =
                            (javax.net.ssl.SSLSocket) sslContext.getSocketFactory()
                                    .createSocket(s, ip, port, false);
                    ssl.setUseClientMode(false);
                    ssl.setSoTimeout(30_000);
                    ssl.startHandshake();
                    in = new java.io.BufferedInputStream(ssl.getInputStream());
                    out = ssl.getOutputStream();
                    resp = readPacket(in, seq);
                    if (resp == null) return;
                } catch (Exception tls) {
                    log.debug("MySQL TLS handshake failed {}: {}", LogSanitizer.clean(ip), tls.getMessage());
                    return;
                }
            }

            String[] creds = parseHandshake(resp);
            String user = creds[0];
            String pass = creds[1];
            String db = creds[2];
            log.info("[MYSQL AUTH] {}:{} -> user='{}' db='{}'", LogSanitizer.clean(ip), port,
                    LogSanitizer.clean(user), LogSanitizer.clean(db));
            if (dbLogger != null) {
                String banner = db.isEmpty() ? "MySQL-Client" : "DB=" + db;
                dbLogger.logAuthAttempt("MYSQL", ip, port, user, pass, banner);
            }

            // Access denied for user (err code 1045)
            out.write(buildAccessDenied(user, (seq[0] + 1) & 0xFF));
            out.flush();
        } catch (Exception e) {
            log.debug("MySQL client error {}: {}", LogSanitizer.clean(ip), e.getMessage());
        } finally {
            guard.release(ip);
        }
    }

    /**
     * Handshake Response 41 (and legacy 320): [4 capability][4 max-packet][1 charset]
     * [23 reserved][NUL user][NUL auth-plugin-data (or len-prefixed)][NUL database]
     */
    public static String[] parseHandshake(byte[] p) {
        try {
            if (p.length < 36) return new String[]{"", "", ""};
            long caps = (p[0] & 0xFFL) | ((p[1] & 0xFFL) << 8) | ((p[2] & 0xFFL) << 16) | ((p[3] & 0xFFL) << 24);
            int off = 4 + 4 + 1 + 23;
            int end = userEnd(p, off);
            String user = new String(p, off, end - off, StandardCharsets.UTF_8);
            off = end + 1;
            String pass;
            if ((caps & 0x00200000L) != 0) { // CLIENT_PLUGIN_AUTH -> lenenc auth data
                int len = p[off] & 0xFF;
                pass = new String(p, off + 1, Math.min(len, 64), StandardCharsets.ISO_8859_1);
                off += 1 + len;
            } else { // legacy: 20 bytes auth response + NUL
                pass = new String(p, off, Math.min(20, p.length - off), StandardCharsets.ISO_8859_1);
                off += 21;
            }
            String db = "";
            if (off < p.length && p[off] != 0) {
                int endDb = userEnd(p, off);
                db = new String(p, off, endDb - off, StandardCharsets.UTF_8);
            }
            return new String[]{user, pass, db};
        } catch (Exception e) {
            return new String[]{"", "", ""};
        }
    }

    private static int userEnd(byte[] p, int from) {
        for (int i = from; i < p.length && i < from + 64; i++) {
            if (p[i] == 0) return i;
        }
        return Math.min(from + 32, p.length);
    }

    /** Reads one MySQL packet: 3-byte LE length, 1-byte seq, payload. Optionally returns the seq. */
    static byte[] readPacket(InputStream in) throws IOException {
        return readPacket(in, null);
    }

    static byte[] readPacket(InputStream in, int[] seqOut) throws IOException {
        byte[] hdr = new byte[4];
        int read = 0;
        while (read < 4) {
            int r = in.read(hdr, read, 4 - read);
            if (r < 0) return null;
            read += r;
        }
        int len = (hdr[0] & 0xFF) | ((hdr[1] & 0xFF) << 8) | ((hdr[2] & 0xFF) << 16);
        if (len == 0 || len > 65536) throw new EOFException("bad packet length");
        if (seqOut != null) seqOut[0] = hdr[3] & 0xFF;
        byte[] payload = new byte[len];
        int got = 0;
        while (got < len) {
            int r = in.read(payload, got, len - got);
            if (r < 0) return null;
            got += r;
        }
        return payload;
    }

    private static String sanitize(String s) {
        return s.replaceAll("[^A-Za-z0-9_.@-]", "_");
    }

    /**
     * Builds a protocol-41 ERR packet: "Access denied for user '...'@'%' (using password: YES)".
     * Layout: [3-byte LE payload length][seq 2] [0xFF][err code 1045 LE]['#']["28000"][message].
     */
    public static byte[] buildAccessDenied(String user) {
        return buildAccessDenied(user, 2);
    }

    public static byte[] buildAccessDenied(String user, int seq) {
        String safeUser = sanitize(user == null ? "" : user);
        String msg = "Access denied for user '" + safeUser + "'@'%' (using password: YES)";
        byte[] msgBytes = msg.getBytes(StandardCharsets.UTF_8);
        int payloadLen = 1 + 2 + 1 + 5 + msgBytes.length;
        byte[] pkt = new byte[4 + payloadLen];
        pkt[0] = (byte) (payloadLen & 0xFF);
        pkt[1] = (byte) ((payloadLen >> 8) & 0xFF);
        pkt[2] = (byte) ((payloadLen >> 16) & 0xFF);
        pkt[3] = (byte) seq;     // sequence id: greeting=0, client response=1 (SSLRequest also 1), reply follows
        int off = 4;
        pkt[off++] = (byte) 0xFF;        // ERR packet
        pkt[off++] = 0x15;               // error code 1045 (LE)
        pkt[off++] = 0x04;
        pkt[off++] = '#';                // SQL state marker
        System.arraycopy("28000".getBytes(StandardCharsets.UTF_8), 0, pkt, off, 5);
        off += 5;
        System.arraycopy(msgBytes, 0, pkt, off, msgBytes.length);
        return pkt;
    }

    private static byte[] buildGreeting() {
        // Build the payload first, then wrap it in the 3-byte length + sequence header
        String version = "8.0.36";
        byte[] ver = version.getBytes(StandardCharsets.UTF_8);
        byte[] authData = "0123456789abcdefghij".getBytes(StandardCharsets.UTF_8); // 20 bytes
        // mysql_native_password instead of caching_sha2_password: mariadb CLI and most
        // brute-force tooling do not speak caching_sha2, which makes them abort the
        // handshake ("Error in server handshake") instead of sending their credentials.
        String plugin = "mysql_native_password";

        java.io.ByteArrayOutputStream payload = new java.io.ByteArrayOutputStream();
        try {
            payload.write(0x0A);                            // protocol 10
            payload.write(ver); payload.write(0);
            payload.write(1); payload.write(0); payload.write(0); payload.write(0); // thread id
            payload.write(authData, 0, 8);                  // auth data part 1
            payload.write(0);                               // filler
            payload.write(0x0D); payload.write(0xAA);       // caps1: LONG_PASSWORD|PROTOCOL_41|SSL|TRANSACTIONS|SECURE_CONNECTION
            payload.write(0x21);                            // charset utf8_general_ci
            payload.write(0x02); payload.write(0x00);       // status flags
            // caps2 (bits 16-31 of the 32-bit capability word, little-endian):
            //   0x0008 = CLIENT_PLUGIN_AUTH (1<<19). Without this flag clients must not
            //   expect the trailing plugin name, and libmariadb aborts the handshake.
            payload.write(0x08); payload.write(0x00);
            payload.write(21);                              // auth plugin data len
            payload.write(new byte[10]);                    // reserved
            payload.write(authData, 8, 12);                 // auth data part 2
            payload.write(0);
            payload.write(plugin.getBytes(StandardCharsets.UTF_8)); payload.write(0);
        } catch (IOException ignored) {}

        byte[] body = payload.toByteArray();
        byte[] pkt = new byte[4 + body.length];
        pkt[0] = (byte) (body.length & 0xFF);
        pkt[1] = (byte) ((body.length >> 8) & 0xFF);
        pkt[2] = (byte) ((body.length >> 16) & 0xFF);
        pkt[3] = 0; // sequence id 0
        System.arraycopy(body, 0, pkt, 4, body.length);
        return pkt;
    }

    private static byte[] buildAuthSwitch() {
        String plugin = "mysql_native_password";
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        try {
            b.write(0xFE);
            b.write(plugin.getBytes(StandardCharsets.UTF_8)); b.write(0);
            b.write("1234567890abcdef".getBytes(StandardCharsets.UTF_8)); b.write(0);
        } catch (IOException ignored) {}
        byte[] payload = b.toByteArray();
        byte[] pkt = new byte[4 + payload.length];
        pkt[0] = (byte) payload.length; pkt[1] = (byte) (payload.length >> 8); pkt[2] = (byte) (payload.length >> 16);
        pkt[3] = 2;
        System.arraycopy(payload, 0, pkt, 4, payload.length);
        return pkt;
    }

}
