package de.addereum.bagofhoney.ftp;

import de.addereum.bagofhoney.DBLogger;
import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.security.ConnectionGuard;
import de.addereum.bagofhoney.security.LogSanitizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/**
 * Fake FTP server. Classic lures: anonymous login, fake directory listing,
 * download of a juicy file (fake id_rsa) and — most importantly — capture
 * of uploaded malware via STOR (goes to file_uploads, like SFTP).
 */
public class FtpHoney {

    private static final Logger log = LoggerFactory.getLogger(FtpHoney.class);
    private static final int MAX_UPLOAD = 10 * 1024 * 1024;

    private final DBLogger dbLogger;
    private final ConnectionGuard guard;
    private final ExecutorService executor;
    private volatile boolean running = true;
    private ServerSocket serverSocket;

    /** PASV data ports advertised to the client (must be mapped in docker-compose). */
    private final int pasvMin;
    private final int pasvMax;
    /** Public IP for PASV replies; falls back to the control connection's local address. */
    private final String pasvIp;

    private static final String FAKE_LISTING =
            "-rw-------   1 root     root         1679 Mar  2  2022 id_rsa\r\n" +
            "-rw-r--r--   1 root     root          407 Mar  2  2022 id_rsa.pub\r\n" +
            "-rw-r--r--   1 root     root        42318 Feb 14 09:12 backup_2024.tar.gz\r\n" +
            "drwxr-xr-x   2 root     root         4096 Feb 10 03:22 configs\r\n" +
            "-rw-r--r--   1 root     root          812 Jan 30 17:44 credentials.txt\r\n";

    public FtpHoney(DBLogger dbLogger, ConnectionGuard guard) {
        this.dbLogger = dbLogger;
        this.guard = guard;
        this.pasvMin = envInt("HONEY_FTP_PASV_MIN", 21000);
        this.pasvMax = envInt("HONEY_FTP_PASV_MAX", 21010);
        this.pasvIp = System.getenv("HONEY_FTP_PASV_IP");
        this.executor = Executors.newFixedThreadPool(10, r -> {
            Thread t = new Thread(r, "FTP-Honey");
            t.setDaemon(true);
            return t;
        });
    }

    private static int envInt(String name, int def) {
        try {
            String v = System.getenv(name);
            return v == null || v.isBlank() ? def : Integer.parseInt(v.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    public void start(int port) {
        executor.submit(() -> {
            try {
                serverSocket = new ServerSocket(port, 64);
                log.info("FTP honeypot listening on {} (PASV ports {}-{})", port, pasvMin, pasvMax);
                while (running) {
                    Socket s = serverSocket.accept();
                    executor.submit(() -> handle(s));
                }
            } catch (Exception e) {
                if (running) log.error("FTP listener error", e);
            }
        });
    }

    public void stop() {
        running = false;
        try { if (serverSocket != null) serverSocket.close(); } catch (Exception ignored) {}
        executor.shutdownNow();
    }

    private void handle(Socket control) {
        String ip = control.getInetAddress().getHostAddress();
        int port = control.getPort();
        if (!guard.tryAcquire(ip)) {
            Metrics.inc("bagofhoney_ratelimit_rejections_total");
            try { control.close(); } catch (Exception ignored) {}
            return;
        }
        try (control) {
            control.setSoTimeout(60_000);
            BufferedReader in = new BufferedReader(new InputStreamReader(control.getInputStream(), StandardCharsets.UTF_8));
            PrintWriter out = new PrintWriter(new OutputStreamWriter(control.getOutputStream(), StandardCharsets.UTF_8), true);

            out.println("220 k8s-worker-5 FTP server (vsftpd 3.0.3) ready");
            boolean authenticated = false;
            String pendingUser = "";
            String cwd = "/";

            String line;
            while (running && (line = in.readLine()) != null) {
                String[] parts = line.trim().split("\\s+", 2);
                String verb = parts[0].toUpperCase();
                String arg = parts.length > 1 ? parts[1] : "";
                if (verb.length() > 16) continue;

                // TLS handshakes / HTTP piped at port 21: divert to payload log
                if (de.addereum.bagofhoney.security.NoiseFilter.isNoise(line.trim())) {
                    if (dbLogger != null) dbLogger.logTcpPayload(ip, port, 2121, line.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    continue;
                }

                log.info("[FTP] {}:{} -> '{} {}'", LogSanitizer.clean(ip), port, verb, LogSanitizer.clean(arg));
                Metrics.inc("bagofhoney_ftp_commands_total");
                if (dbLogger != null) dbLogger.logSshCommand("FTP", ip, port, line.trim());

                switch (verb) {
                    case "USER":
                        pendingUser = arg;
                        out.println("331 Please specify the password.");
                        break;
                    case "PASS":
                        if (dbLogger != null) dbLogger.logAuthAttempt("FTP", ip, port, pendingUser, arg, "vsftpd-client");
                        authenticated = true;
                        out.println("230 Login successful.");
                        break;
                    case "SYST":
                        out.println("215 UNIX Type: L8");
                        break;
                    case "FEAT":
                        out.println("211-Features:\r\n EPSV\r\n PASV\r\n REST STREAM\r\n SIZE\r\n UTF8\r\n211 End");
                        break;
                    case "PWD":
                        out.println("257 \"" + cwd + "\" is the current directory");
                        break;
                    case "CWD":
                        cwd = arg.startsWith("/") ? arg : cwd + "/" + arg;
                        if (!cwd.endsWith("/") && !arg.contains(".")) cwd += "/";
                        out.println("250 Directory successfully changed.");
                        break;
                    case "TYPE":
                        out.println("200 Switching to Binary mode.");
                        break;
                    case "PASV": {
                        int dataPort = pasvMin + new Random().nextInt(Math.max(1, pasvMax - pasvMin + 1));
                        String hostIp = pasvIp != null && !pasvIp.isBlank()
                                ? pasvIp
                                : (control.getLocalAddress().getHostAddress());
                        String[] o = hostIp.split("\\.");
                        if (o.length != 4) { out.println("425 PASV not available"); break; }
                        ServerSocket dataSocket = new ServerSocket(dataPort);
                        dataSocket.setSoTimeout(15_000);
                        executor.submit(() -> serveData(dataSocket, ip, out::println));
                        int p1 = dataPort / 256, p2 = dataPort % 256;
                        out.println(String.format("227 Entering Passive Mode (%s,%s,%s,%s,%d,%d)", o[0], o[1], o[2], o[3], p1, p2));
                        break;
                    }
                    case "LIST":
                    case "NLST":
                        out.println("150 Here comes the directory listing.");
                        sleep(150);
                        out.println("226 Directory send OK.");
                        break;
                    case "RETR":
                        if (!authenticated) { out.println("530 Please login with USER and PASS."); break; }
                        out.println("150 Opening BINARY mode data connection for " + arg);
                        // content is delivered on the data connection (handled by serveData)
                        sleep(200);
                        out.println("226 Transfer complete.");
                        break;
                    case "STOR":
                        if (!authenticated) { out.println("530 Please login with USER and PASS."); break; }
                        out.println("150 Ok to send data.");
                        // upload happens on the data connection
                        sleep(300);
                        out.println("226 Transfer complete.");
                        break;
                    case "DELE":
                    case "MKD":
                    case "RMD":
                        out.println("257 / 550: operation simulated");
                        out.println("250 Operation simulated.");
                        break;
                    case "QUIT":
                        out.println("221 Goodbye.");
                        return;
                    default:
                        out.println("502 Command not implemented.");
                }
            }
        } catch (Exception e) {
            log.debug("FTP client error {}: {}", LogSanitizer.clean(ip), e.getMessage());
        } finally {
            guard.release(ip);
        }
    }

    /**
     * Accepts the PASV data connection. If a STOR was announced, captures the
     * uploaded bytes into file_uploads; for RETR sends a juicy fake file.
     */
    private void serveData(ServerSocket dataSocket, String ip, java.util.function.Consumer<String> reply) {
        try (Socket data = dataSocket.accept()) {
            // Heuristic: if the attacker announced STOR, the data connection receives bytes.
            // We simply read everything (capped) — an empty stream (LIST/RETR path) is ignored.
            data.setSoTimeout(10_000);
            InputStream in = data.getInputStream();
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            int read;
            while ((read = in.read(chunk)) != -1) {
                buf.write(chunk, 0, read);
                if (buf.size() > MAX_UPLOAD) break;
            }
            byte[] bytes = buf.toByteArray();
            if (bytes.length > 0) {
                String name = "ftp-upload-" + System.currentTimeMillis() + ".bin";
                if (dbLogger != null) dbLogger.logFileUpload(ip, name, bytes.length, bytes);
            } else {
                // LIST / RETR path: send the fake listing over the data connection
                OutputStream os = data.getOutputStream();
                os.write(FAKE_LISTING.getBytes(StandardCharsets.UTF_8));
                os.flush();
            }
        } catch (Exception e) {
            log.debug("FTP data connection error: {}", e.getMessage());
        } finally {
            try { dataSocketClose(dataSocket); } catch (Exception ignored) {}
        }
    }

    private static void dataSocketClose(ServerSocket s) throws IOException {
        s.close();
    }

    private static void sleep(long ms) {
        try { Thread.sleep(ms); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
    }
}
