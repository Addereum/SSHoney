package de.addereum.bagofhoney.rdp;

import de.addereum.bagofhoney.DBLogger;
import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.security.ConnectionGuard;
import de.addereum.bagofhoney.security.LogSanitizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Fake RDP server (TCP 3389). Speaks enough of the RDP connection sequence to
 * look real to scanners and brute-force tools:
 *  - X.224 Connection Request -> Connection Confirm (negotiation failure RDP_NEG_FAILURE:
 *    tools fall back to legacy security and send credentials)
 *  - X.224 Client Info PDU (username/password in clear text for legacy login) -> logged,
 *    connection dropped with a generic disconnect
 */
public class RdpHoney {

    private static final Logger log = LoggerFactory.getLogger(RdpHoney.class);
    private static final int MAX_PDU = 8192;

    private final DBLogger dbLogger;
    private final ConnectionGuard guard;
    private final ExecutorService executor;
    private volatile boolean running = true;
    private ServerSocket serverSocket;

    public RdpHoney(DBLogger dbLogger, ConnectionGuard guard) {
        this.dbLogger = dbLogger;
        this.guard = guard;
        this.executor = Executors.newFixedThreadPool(10, r -> {
            Thread t = new Thread(r, "RDP-Honey");
            t.setDaemon(true);
            return t;
        });
    }

    public void start(int port) {
        executor.submit(() -> {
            try {
                serverSocket = new ServerSocket(port, 64);
                log.info("RDP honeypot listening on {}", port);
                while (running) {
                    Socket s = serverSocket.accept();
                    executor.submit(() -> handle(s));
                }
            } catch (Exception e) {
                if (running) log.error("RDP listener error", e);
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

            // Phase 1: X.224 Connection Request (CCPDU: TPKT header 0x03 0x00 + len, X.224 type 0xE0)
            byte[] req = readX224(in);
            if (req == null) return;
            Metrics.inc("bagofhoney_rdp_connections_total");

            // Connection Confirm with RDP_NEG_FAILURE (PROTOCOL_RDP fallback hint)
            byte[] cc = new byte[19];
            cc[0] = 0x03; cc[1] = 0x00; cc[2] = 0x00; cc[3] = 19;      // TPKT
            cc[4] = (byte) 0xD0;                                        // X.224 CC
            cc[5] = 0x00; cc[6] = 0x00;                                 // dst-ref, src-ref
            cc[7] = 0x00; cc[8] = 0x00; cc[9] = 0x00; cc[10] = 0x00;    // class 0
            cc[11] = 0x02; cc[12] = 0x00; cc[13] = 0x08;                // RDP_NEG_FAILURE, len 8
            cc[14] = 0x00; cc[15] = 0x00; cc[16] = 0x00; cc[17] = 0x00; cc[18] = (byte) 0x02; // PROTOCOL_RDP
            out.write(cc);
            out.flush();

            // Phase 2: Client Info PDU contains legacy credentials (username/password)
            while (running) {
                byte[] pdu = readX224(in);
                if (pdu == null) break;
                extractCredentials(pdu, ip, port);
                // Generic disconnect: MCS Disconnect Provider Ultimatum
                out.write(new byte[]{0x03, 0x00, 0x00, 0x08, (byte) 0x02, (byte) 0xF0, (byte) 0x80, 0x78});
                out.flush();
                break; // drop the connection like a failed login
            }
        } catch (Exception e) {
            log.debug("RDP client error {}: {}", LogSanitizer.clean(ip), e.getMessage());
        } finally {
            guard.release(ip);
        }
    }

    /** Reads one TPKT-framed X.224 PDU. Returns null on EOF/timeout/protocol garbage. */
    private byte[] readX224(InputStream in) throws IOException {
        byte[] hdr = readFully(in, 4);
        if (hdr == null) return null;
        if ((hdr[0] & 0xFF) != 0x03) return null; // not TPKT
        int len = ((hdr[2] & 0xFF) << 8) | (hdr[3] & 0xFF);
        if (len < 4 || len > MAX_PDU) return null;
        byte[] body = readFully(in, len - 4);
        if (body == null) return null;
        ByteArrayOutputStream bos = new ByteArrayOutputStream(len);
        bos.write(hdr, 0, 4);
        bos.write(body, 0, body.length);
        return bos.toByteArray();
    }

    /**
     * Client Info PDU: ... [InfoPacket: ... CodePage(4) flags(4) cbDomain(2) cbUser(2) cbPass(2)
     * ... then strings]. We scan conservatively for the length-prefixed fields.
     */
    private void extractCredentials(byte[] pdu, String ip, int port) {
        try {
            if (pdu.length < 60) return;
            // locate the TS_INFO_PACKET: skip fixed headers, look for plausible length triplets
            for (int off = 11; off + 6 <= pdu.length; off++) {
                int cbDomain = u16(pdu, off);
                int cbUser = u16(pdu, off + 2);
                int cbPass = u16(pdu, off + 4);
                if (cbUser == 0 || cbUser > 512 || cbPass == 0 || cbPass > 512 || cbDomain > 512) continue;
                int p = off + 6 + cbDomain + 8; // + cbPad(2)+codepage... conservative skip to string area
                if (p + cbUser + cbPass > pdu.length) continue;
                String user = new String(pdu, p, cbUser, StandardCharsets.UTF_16LE).trim();
                String pass = new String(pdu, p + cbUser, cbPass, StandardCharsets.UTF_16LE).trim();
                if (!user.isEmpty() && user.chars().allMatch(c -> c >= 32 && c < 127)
                        && pass.chars().allMatch(c -> c >= 32 && c < 127)) {
                    logAuth(ip, port, user, pass);
                    return;
                }
            }
            // Could not parse credentials: log the probe as payload
            if (dbLogger != null) dbLogger.logTcpPayload(ip, port, 3389, pdu);
        } catch (Exception ignored) {
        }
    }

    private void logAuth(String ip, int port, String user, String pass) {
        log.info("[RDP AUTH] {}:{} -> user='{}'", LogSanitizer.clean(ip), port, LogSanitizer.clean(user));
        if (dbLogger != null) {
            dbLogger.logAuthAttempt("RDP", ip, port, user, pass, "MS-TSC");
        }
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static byte[] readFully(InputStream in, int n) throws IOException {
        byte[] buf = new byte[n];
        int read = 0;
        while (read < n) {
            int r = in.read(buf, read, n - read);
            if (r < 0) return null;
            read += r;
        }
        return buf;
    }
}
