package de.addereum.bagofhoney.redis;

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
 * Fake Redis server (RESP protocol). Lures the classic redis attacks:
 * INFO recon, CONFIG SET dir + cron writes, SLAVEOF rogue master,
 * MODULE LOAD and EVAL — all logged, all harmless.
 */
public class RedisHoney {

    private static final Logger log = LoggerFactory.getLogger(RedisHoney.class);

    private final DBLogger dbLogger;
    private final ConnectionGuard guard;
    private final ExecutorService executor;
    private volatile boolean running = true;
    private ServerSocket serverSocket;

    private static final String INFO = "# Server\r\nredis_version:7.2.4\r\nredis_git_sha1:00000000\r\n" +
            "redis_git_dirty:0\r\nredis_build_id:8d3b0f8f6b9e2a1c\r\nredis_mode:standalone\r\n" +
            "os:Linux 5.4.0-104-generic x86_64\r\narch_bits:64\r\n" +
            "run_id:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d\r\ntcp_port:6379\r\nuptime_in_seconds:3628800\r\n" +
            "uptime_in_days:42\r\n" +
            "# Clients\r\nconnected_clients:2\r\nblocked_clients:0\r\n" +
            "# Memory\r\nused_memory:1048576\r\nused_memory_human:1.00M\r\nmaxmemory:0\r\n" +
            "# Persistence\r\nloading:0\r\nrdb_last_save_time:1700000000\r\nrdb_last_bgsave_status:ok\r\n" +
            "# Keyspace\r\ndb0:keys=8,expires=0,avg_ttl=0\r\n";

    public RedisHoney(DBLogger dbLogger, ConnectionGuard guard) {
        this.dbLogger = dbLogger;
        this.guard = guard;
        this.executor = Executors.newFixedThreadPool(10, r -> {
            Thread t = new Thread(r, "Redis-Honey");
            t.setDaemon(true);
            return t;
        });
    }

    public void start(int port) {
        executor.submit(() -> {
            try {
                serverSocket = new ServerSocket(port, 64);
                log.info("Redis honeypot listening on {}", port);
                while (running) {
                    Socket s = serverSocket.accept();
                    executor.submit(() -> handle(s));
                }
            } catch (Exception e) {
                if (running) log.error("Redis listener error", e);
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
            BufferedInputStream in = new BufferedInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            List<String> cmd;
            while ((cmd = readCommand(in)) != null && running) {
                if (cmd.isEmpty()) continue;
                String joined = String.join(" ", cmd);
                // TLS handshakes / HTTP piped at 6379: log as payload, keep RESP clean
                if (de.addereum.bagofhoney.security.NoiseFilter.isNoise(joined)) {
                    if (dbLogger != null) dbLogger.logTcpPayload(ip, port, 6379, joined.getBytes(StandardCharsets.UTF_8));
                    continue;
                }
                if (joined.length() > 512) joined = joined.substring(0, 512);
                log.info("[REDIS] {}:{} -> '{}'", LogSanitizer.clean(ip), port, LogSanitizer.clean(joined));
                Metrics.inc("bagofhoney_redis_commands_total");
                if (dbLogger != null) dbLogger.logSshCommand("REDIS", ip, port, joined);

                String reply = respond(cmd.get(0).toUpperCase(), cmd, ip, port);
                if (reply == null) break; // QUIT / error -> close
                out.write(reply.getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        } catch (Exception e) {
            log.debug("Redis client error {}: {}", LogSanitizer.clean(ip), e.getMessage());
        } finally {
            guard.release(ip);
        }
    }

    /** Minimal RESP parser: arrays of bulk strings + inline commands. */
    public static List<String> readCommand(InputStream in) throws IOException {
        int b = in.read();
        if (b == -1) return null;
        if (b == '*') {
            String countLine = readLine(in);
            int count;
            try { count = Integer.parseInt(countLine.trim()); } catch (NumberFormatException e) { return null; }
            if (count <= 0 || count > 64) return Collections.emptyList();
            List<String> parts = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                int p = in.read();
                if (p != '$') return null; // only bulk strings expected
                String lenLine = readLine(in);
                int len;
                try { len = Integer.parseInt(lenLine.trim()); } catch (NumberFormatException e) { return null; }
                if (len < 0 || len > 8192) return null;
                byte[] buf = new byte[len];
                int read = 0;
                while (read < len) {
                    int r = in.read(buf, read, len - read);
                    if (r == -1) return null;
                    read += r;
                }
                in.read(); // trailing \r
                in.read(); // trailing \n
                parts.add(new String(buf, StandardCharsets.UTF_8));
            }
            return parts;
        }
        // inline command
        String line = readLineStartingWith((char) b, in);
        if (line == null || line.isBlank()) return Collections.emptyList();
        return Arrays.asList(line.trim().split("\\s+"));
    }

    private static String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int prev = -1, c;
        while ((c = in.read()) != -1) {
            if (prev == '\r' && c == '\n') break;
            if (prev != -1) sb.append((char) prev);
            prev = c;
        }
        return sb.toString();
    }

    private static String readLineStartingWith(char first, InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder().append(first);
        int c;
        while ((c = in.read()) != -1 && c != '\n') {
            if (c != '\r') sb.append((char) c);
            if (sb.length() > 512) break;
        }
        return sb.toString();
    }

    private String respond(String verb, List<String> cmd, String ip, int port) {
        switch (verb) {
            case "PING":
                return cmd.size() > 1 ? bulk(cmd.get(1)) : "+PONG\r\n";
            case "HELLO":
                return "-ERR unknown command 'HELLO'\r\n";
            case "AUTH": {
                String user = cmd.size() > 2 ? cmd.get(1) : "default";
                String pass = cmd.get(cmd.size() - 1);
                if (dbLogger != null) dbLogger.logAuthAttempt("REDIS", ip, port, user, pass, "redis-client");
                return "+OK\r\n";
            }
            case "INFO":
                return bulk(INFO);
            case "CONFIG": {
                if (cmd.size() >= 3 && cmd.get(1).equalsIgnoreCase("GET")) {
                    String param = cmd.get(2);
                    if (param.equalsIgnoreCase("dir")) return array(bulk("dir"), bulk("/var/lib/redis"));
                    if (param.equalsIgnoreCase("dbfilename")) return array(bulk("dbfilename"), bulk("dump.rdb"));
                    return array(bulk(param), bulk(""));
                }
                if (cmd.size() >= 3 && cmd.get(1).equalsIgnoreCase("SET")) {
                    // Classic cron-write attack: CONFIG SET dir /var/spool/cron
                    if (dbLogger != null) {
                        dbLogger.getNotifier().addAlert(String.format(
                                "🚨 [REDIS CONFIG SET] %s -> CONFIG SET %s '%s'", ip, cmd.get(2), LogSanitizer.clean(cmd.get(3))));
                    }
                    return "+OK\r\n";
                }
                return "+OK\r\n";
            }
            case "SET":
            case "SETEX":
            case "MSET":
                return "+OK\r\n";
            case "GET":
                return "$-1\r\n";
            case "KEYS":
            case "SMEMBERS":
                return "*0\r\n";
            case "DEL":
            case "EXISTS":
            case "DBSIZE":
                return ":1\r\n";
            case "SELECT":
            case "CLIENT":
            case "COMMAND":
            case "SLAVEOF":
            case "REPLICAOF":
                if (verb.equals("SLAVEOF") || verb.equals("REPLICAOF")) {
                    if (dbLogger != null) {
                        dbLogger.getNotifier().addAlert(String.format("🚨 [REDIS SLAVEOF] %s tried replication attack", ip));
                    }
                }
                return "+OK\r\n";
            case "EVAL":
            case "EVALSHA":
            case "MODULE":
            case "DEBUG":
                if (dbLogger != null) {
                    dbLogger.getNotifier().addAlert(String.format(
                            "🚨 [REDIS %s] %s tried %s", verb, ip, LogSanitizer.clean(String.join(" ", cmd))));
                }
                return "-ERR " + verb.toLowerCase() + " command not allowed\r\n";
            case "QUIT":
                return "+OK\r\n";
            default:
                return "-ERR unknown command '" + verb.toLowerCase() + "'\r\n";
        }
    }

    private static String bulk(String s) {
        return "$" + s.length() + "\r\n" + s + "\r\n";
    }

    private static String array(String... items) {
        StringBuilder sb = new StringBuilder("*").append(items.length).append("\r\n");
        for (String i : items) sb.append(i);
        return sb.toString();
    }
}
