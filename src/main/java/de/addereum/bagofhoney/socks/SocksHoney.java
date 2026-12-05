package de.addereum.bagofhoney.socks;

import de.addereum.bagofhoney.DBLogger;
import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.security.ConnectionGuard;
import de.addereum.bagofhoney.security.LogSanitizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Fake SOCKS5 proxy (TCP 1080). Open proxies are mass-scanned for relaying
 * spam/attacks. Every CONNECT/UDP-ASSOCIATE request (the attacker's real
 * target) is accepted on the wire and then silently dropped — the requesting
 * address, target and (for the common "user/pass" auth) credentials are logged.
 */
public class SocksHoney {

    private static final Logger log = LoggerFactory.getLogger(SocksHoney.class);

    private final DBLogger dbLogger;
    private final ConnectionGuard guard;
    private final ExecutorService executor;
    private volatile boolean running = true;
    private ServerSocket serverSocket;

    public SocksHoney(DBLogger dbLogger, ConnectionGuard guard) {
        this.dbLogger = dbLogger;
        this.guard = guard;
        this.executor = Executors.newFixedThreadPool(10, r -> {
            Thread t = new Thread(r, "SOCKS-Honey");
            t.setDaemon(true);
            return t;
        });
    }

    public void start(int port) {
        executor.submit(() -> {
            try {
                serverSocket = new ServerSocket(port, 64);
                log.info("SOCKS honeypot listening on {}", port);
                while (running) {
                    Socket s = serverSocket.accept();
                    executor.submit(() -> handle(s));
                }
            } catch (Exception e) {
                if (running) log.error("SOCKS listener error", e);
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

            // Greeting: VER NMETHODS METHODS
            int ver = in.read();
            if (ver == 5) {
                handleSocks5(s, in, out, ip, port);
            } else if (ver == 4) {
                handleSocks4(s, in, ip, port);
            } else {
                // random garbage / HTTP probes
                if (dbLogger != null) dbLogger.logTcpPayload(ip, port, 1080, new byte[]{(byte) ver});
            }
        } catch (Exception e) {
            log.debug("SOCKS client error {}: {}", LogSanitizer.clean(ip), e.getMessage());
        } finally {
            guard.release(ip);
        }
    }

    private void handleSocks5(Socket s, InputStream in, OutputStream out, String ip, int port) throws Exception {        int nmethods = in.read();
        if (nmethods < 1 || nmethods > 8) return;
        byte[] methods = new byte[nmethods];
        if (in.readNBytes(methods, 0, nmethods) < nmethods) return;
        boolean wantsUserPass = false;
        for (byte m : methods) if (m == 2) wantsUserPass = true;

        Metrics.inc("bagofhoney_socks_connections_total");

        if (wantsUserPass) {
            out.write(new byte[]{0x05, 0x02}); // choose username/password auth
            out.flush();
            // U-P subnegotiation: VER ULEN UNAME PLEN PASSWD
            int ulen = in.read();
            if (ulen < 1 || ulen > 255) return;
            byte[] user = in.readNBytes(ulen);
            int plen = in.read();
            if (plen < 0 || plen > 255) return;
            byte[] pass = in.readNBytes(plen);
            logAuth(ip, port, new String(user, StandardCharsets.UTF_8), new String(pass, StandardCharsets.UTF_8));
        } else {
            out.write(new byte[]{0x05, 0x00}); // no auth required
            out.flush();
        }

        // Request: VER CMD RSV ATYP DST.ADDR DST.PORT
        int reqVer = in.read();
        int cmd = in.read();
        in.read(); // RSV
        int atyp = in.read();
        if (reqVer != 5 || cmd < 1 || cmd > 3 || atyp < 1 || atyp > 4) return;
        String target;
        if (atyp == 1) {
            byte[] a = in.readNBytes(4);
            target = InetAddress.getByAddress(a).getHostAddress();
        } else if (atyp == 3) {
            int len = in.read();
            if (len < 1 || len > 255) return;
            target = new String(in.readNBytes(len), StandardCharsets.UTF_8);
        } else {
            byte[] a = in.readNBytes(16);
            target = InetAddress.getByAddress(a).getHostAddress();
        }
        int hi = in.read(), lo = in.read();
        if (hi < 0 || lo < 0) return;
        int tport = (hi << 8) | lo;

        log.info("[SOCKS] {}:{} -> CMD={} target={}:{}", LogSanitizer.clean(ip), port, cmd, LogSanitizer.clean(target), tport);
        if (dbLogger != null) {
            dbLogger.logSshCommand("SOCKS5", ip, port, "CMD=" + cmdName(cmd) + " -> " + target + ":" + tport);
        }

        // Accept, then stall & drop: the relay never works
        out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
        out.flush();
        Thread.sleep(5_000); // hold the connection like a real proxy attempt
    }

    private void handleSocks4(Socket s, InputStream in, String ip, int port) throws Exception {
        // SOCKS4: CMD(1) DSTPORT(2) DSTIP(4) [USERID] NUL
        int cmd = in.read();
        byte[] rest = in.readNBytes(6);
        if (cmd < 1 || cmd > 2 || rest.length < 6) return;
        int tport = ((rest[0] & 0xFF) << 8) | (rest[1] & 0xFF);
        String target = (rest[2] & 0xFF) + "." + (rest[3] & 0xFF) + "." + (rest[4] & 0xFF) + "." + (rest[5] & 0xFF);
        log.info("[SOCKS4] {}:{} -> CMD={} target={}:{}", LogSanitizer.clean(ip), port, cmd, LogSanitizer.clean(target), tport);
        if (dbLogger != null) {
            dbLogger.logSshCommand("SOCKS5", ip, port, "CMD=" + cmdName(cmd) + " -> " + target + ":" + tport);
        }
        outReply(s);
        Thread.sleep(5_000);
    }

    private void outReply(Socket s) throws IOException {
        s.getOutputStream().write(new byte[]{0x00, 0x5A, 0, 0, 0, 0, 0, 0});
        s.getOutputStream().flush();
    }

    private static String cmdName(int cmd) {
        return switch (cmd) {
            case 1 -> "CONNECT";
            case 2 -> "BIND";
            case 3 -> "UDP-ASSOCIATE";
            default -> "CMD" + cmd;
        };
    }

    private void logAuth(String ip, int port, String user, String pass) {
        log.info("[SOCKS AUTH] {}:{} -> user='{}'", LogSanitizer.clean(ip), port, LogSanitizer.clean(user));
        if (dbLogger != null) {
            dbLogger.logAuthAttempt("SOCKS5", ip, port, user, pass, "SOCKS5-Client");
        }
    }
}
