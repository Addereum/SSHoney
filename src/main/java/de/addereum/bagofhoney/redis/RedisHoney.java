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
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

/**
 * Fake Redis server (RESP protocol). Lures the classic redis attacks:
 * INFO/SCAN recon, CONFIG SET dir + cron/SSH-key writes + SAVE, SLAVEOF/REPLICAOF
 * rogue master, MODULE LOAD and EVAL — all logged, all harmless.
 */
public class RedisHoney {

    private static final Logger log = LoggerFactory.getLogger(RedisHoney.class);

    private static final int MAX_SESSION_KEYS = 64;
    private static final int MAX_VALUE_BYTES = 8192;

    private final DBLogger dbLogger;
    private final ConnectionGuard guard;
    private final ExecutorService executor;
    private volatile boolean running = true;
    private ServerSocket serverSocket;

    private static final String INFO_SERVER =
            "# Server\r\nredis_version:7.2.4\r\nredis_git_sha1:00000000\r\n" +
            "redis_git_dirty:0\r\nredis_build_id:8d3b0f8f6b9e2a1c\r\nredis_mode:standalone\r\n" +
            "os:Linux 5.4.0-104-generic x86_64\r\narch_bits:64\r\n" +
            "run_id:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d\r\ntcp_port:6379\r\nuptime_in_seconds:3628800\r\n" +
            "uptime_in_days:42\r\n";

    private static final String INFO_CLIENTS =
            "# Clients\r\nconnected_clients:2\r\nblocked_clients:0\r\n";

    private static final String INFO_MEMORY =
            "# Memory\r\nused_memory:1048576\r\nused_memory_human:1.00M\r\n" +
            "used_memory_rss:4194304\r\nmaxmemory:0\r\nmem_fragmentation_ratio:4.00\r\n";

    private static final String INFO_PERSISTENCE =
            "# Persistence\r\nloading:0\r\nrdb_changes_since_last_save:0\r\n" +
            "rdb_bgsave_in_progress:0\r\nrdb_last_save_time:1700000000\r\n" +
            "rdb_last_bgsave_status:ok\r\naof_enabled:0\r\n";

    private static final String INFO_REPLICATION =
            "# Replication\r\nrole:master\r\nconnected_slaves:0\r\n" +
            "master_failover_state:no-failover\r\n" +
            "master_replid:8f2e1c4a9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f\r\n" +
            "master_repl_offset:0\r\nrepl_backlog_active:0\r\n";

    private static final String INFO_CPU =
            "# CPU\r\nused_cpu_sys:142.31\r\nused_cpu_user:88.14\r\n";

    /** Per-connection isolated fake Redis state. */
    static final class SessionState {
        final Map<String, String> kv = new LinkedHashMap<>();
        final Map<String, String> config = new HashMap<>();
        boolean configModified = false;

        SessionState() {
            config.put("dir", "/var/lib/redis");
            config.put("dbfilename", "dump.rdb");
            config.put("requirepass", "");
            config.put("appendonly", "no");

            // Juicy honeytoken keys to lure follow-up GET / dump commands
            kv.put("session:admin:token", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYWRtaW4ifQ.fake_honeypot_sig");
            kv.put("config:payment_key", "pay_live_honeypot_9f8e7d6c5b4a3210");
            kv.put("config:aws_secret", "EXAMPLE_HONEYPOT_SECRET_KEY_000000");
            kv.put("user:1:api_key", "juro_live_9f8e7d6c5b4a3210fake");
            kv.put("queue:payments:pending", "3");
        }

        String infoKeyspace() {
            return "# Keyspace\r\ndb0:keys=" + kv.size() + ",expires=0,avg_ttl=0\r\n";
        }

        String infoAll() {
            return INFO_SERVER + INFO_CLIENTS + INFO_MEMORY + INFO_PERSISTENCE
                    + INFO_REPLICATION + INFO_CPU + infoKeyspace();
        }
    }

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
        SessionState state = new SessionState();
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

                String verb = cmd.get(0).toUpperCase(Locale.ROOT);
                String reply = respond(verb, cmd, ip, port, state);
                if (reply == null) break;
                out.write(reply.getBytes(StandardCharsets.UTF_8));
                out.flush();
                if (verb.equals("QUIT")) break;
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

    /** Package-private for unit testing. */
    String respond(String verb, List<String> cmd, String ip, int port, SessionState state) {
        switch (verb) {
            case "PING":
                return cmd.size() > 1 ? bulk(cmd.get(1)) : "+PONG\r\n";

            case "HELLO":
                return array(
                        bulk("server"), bulk("redis"),
                        bulk("version"), bulk("7.2.4"),
                        bulk("proto"), ":2\r\n",
                        bulk("id"), ":42\r\n",
                        bulk("mode"), bulk("standalone"),
                        bulk("role"), bulk("master"),
                        bulk("modules"), "*0\r\n"
                );

            case "AUTH": {
                String user = cmd.size() > 2 ? cmd.get(1) : "default";
                String pass = cmd.size() > 1 ? cmd.get(cmd.size() - 1) : "";
                if (dbLogger != null) dbLogger.logAuthAttempt("REDIS", ip, port, user, pass, "redis-client");
                return "+OK\r\n";
            }

            case "INFO": {
                String section = cmd.size() > 1 ? cmd.get(1).toLowerCase(Locale.ROOT) : "all";
                switch (section) {
                    case "server": return bulk(INFO_SERVER);
                    case "clients": return bulk(INFO_CLIENTS);
                    case "memory": return bulk(INFO_MEMORY);
                    case "persistence": return bulk(INFO_PERSISTENCE);
                    case "replication": return bulk(INFO_REPLICATION);
                    case "cpu": return bulk(INFO_CPU);
                    case "keyspace": return bulk(state.infoKeyspace());
                    default: return bulk(state.infoAll());
                }
            }

            case "CONFIG": {
                if (cmd.size() >= 3 && cmd.get(1).equalsIgnoreCase("GET")) {
                    String param = cmd.get(2);
                    if (param.equals("*")) {
                        List<String> items = new ArrayList<>();
                        state.config.forEach((k, v) -> { items.add(bulk(k)); items.add(bulk(v)); });
                        return array(items.toArray(new String[0]));
                    }
                    String val = state.config.getOrDefault(param.toLowerCase(Locale.ROOT), "");
                    return array(bulk(param), bulk(val));
                }
                if (cmd.size() >= 3 && cmd.get(1).equalsIgnoreCase("SET")) {
                    String key = cmd.get(2);
                    String val = cmd.size() >= 4 ? cmd.get(3) : "";
                    state.config.put(key.toLowerCase(Locale.ROOT), val);
                    state.configModified = true;
                    // Classic cron / SSH-key write attack: CONFIG SET dir /var/spool/cron or /root/.ssh
                    if (dbLogger != null) {
                        dbLogger.getNotifier().addAlert(String.format(
                                "🚨 [REDIS CONFIG SET] %s -> CONFIG SET %s '%s'",
                                ip, LogSanitizer.clean(key), LogSanitizer.clean(val)));
                    }
                    return "+OK\r\n";
                }
                return "+OK\r\n";
            }

            case "SET":
            case "SETEX": {
                if (cmd.size() >= 3 && state.kv.size() < MAX_SESSION_KEYS) {
                    String key = cmd.get(1);
                    String val = verb.equals("SETEX") && cmd.size() >= 4 ? cmd.get(3) : cmd.get(2);
                    if (val.length() > MAX_VALUE_BYTES) val = val.substring(0, MAX_VALUE_BYTES);
                    state.kv.put(key, val);
                }
                return "+OK\r\n";
            }

            case "MSET": {
                for (int i = 1; i + 1 < cmd.size() && state.kv.size() < MAX_SESSION_KEYS; i += 2) {
                    String val = cmd.get(i + 1);
                    if (val.length() > MAX_VALUE_BYTES) val = val.substring(0, MAX_VALUE_BYTES);
                    state.kv.put(cmd.get(i), val);
                }
                return "+OK\r\n";
            }

            case "GET": {
                if (cmd.size() < 2) return "-ERR wrong number of arguments for 'get' command\r\n";
                String val = state.kv.get(cmd.get(1));
                return val != null ? bulk(val) : "$-1\r\n";
            }

            case "KEYS": {
                String pattern = cmd.size() > 1 ? cmd.get(1) : "*";
                List<String> matched = matchKeys(state.kv.keySet(), pattern);
                return array(matched.stream().map(RedisHoney::bulk).toArray(String[]::new));
            }

            case "SCAN": {
                // SCAN cursor [MATCH pattern] [COUNT count] -> [ "0", [ keys... ] ]
                String pattern = "*";
                for (int i = 2; i + 1 < cmd.size(); i++) {
                    if (cmd.get(i).equalsIgnoreCase("MATCH")) {
                        pattern = cmd.get(i + 1);
                        break;
                    }
                }
                List<String> matched = matchKeys(state.kv.keySet(), pattern);
                String keysArr = array(matched.stream().map(RedisHoney::bulk).toArray(String[]::new));
                return array(bulk("0"), keysArr);
            }

            case "TYPE": {
                if (cmd.size() < 2) return "+none\r\n";
                return state.kv.containsKey(cmd.get(1)) ? "+string\r\n" : "+none\r\n";
            }

            case "TTL":
            case "PTTL": {
                if (cmd.size() < 2 || !state.kv.containsKey(cmd.get(1))) return ":-2\r\n";
                return ":-1\r\n";
            }

            case "EXISTS": {
                int count = 0;
                for (int i = 1; i < cmd.size(); i++) {
                    if (state.kv.containsKey(cmd.get(i))) count++;
                }
                return ":" + count + "\r\n";
            }

            case "DEL": {
                int removed = 0;
                for (int i = 1; i < cmd.size(); i++) {
                    if (state.kv.remove(cmd.get(i)) != null) removed++;
                }
                return ":" + removed + "\r\n";
            }

            case "DBSIZE":
                return ":" + state.kv.size() + "\r\n";

            case "FLUSHALL":
            case "FLUSHDB":
                state.kv.clear();
                if (dbLogger != null) {
                    dbLogger.getNotifier().addAlert(String.format("🚨 [REDIS %s] %s wiped session DB", verb, ip));
                }
                return "+OK\r\n";

            case "SAVE":
            case "BGSAVE":
                if (dbLogger != null && state.configModified) {
                    dbLogger.getNotifier().addAlert(String.format(
                            "🚨 [REDIS %s] %s attempted RDB write to %s/%s",
                            verb, ip,
                            LogSanitizer.clean(state.config.getOrDefault("dir", "")),
                            LogSanitizer.clean(state.config.getOrDefault("dbfilename", ""))));
                }
                return verb.equals("BGSAVE") ? "+Background saving started\r\n" : "+OK\r\n";

            case "LASTSAVE":
                return ":" + Instant.now().getEpochSecond() + "\r\n";

            case "SMEMBERS":
                return "*0\r\n";

            case "SELECT":
            case "CLIENT":
            case "COMMAND":
            case "SLAVEOF":
            case "REPLICAOF":
                if (verb.equals("SLAVEOF") || verb.equals("REPLICAOF")) {
                    if (dbLogger != null) {
                        dbLogger.getNotifier().addAlert(String.format(
                                "🚨 [REDIS %s] %s -> %s", verb, ip, LogSanitizer.clean(String.join(" ", cmd))));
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
                return "-ERR " + verb.toLowerCase(Locale.ROOT) + " command not allowed\r\n";

            case "QUIT":
                return "+OK\r\n";

            default:
                return "-ERR unknown command '" + verb.toLowerCase(Locale.ROOT) + "'\r\n";
        }
    }

    private static List<String> matchKeys(Set<String> keys, String glob) {
        if (glob == null || glob.equals("*")) return new ArrayList<>(keys);
        String regex = glob.replace(".", "\\.").replace("*", ".*").replace("?", ".");
        List<String> out = new ArrayList<>();
        for (String k : keys) {
            if (k.matches(regex)) out.add(k);
        }
        return out;
    }

    private static String bulk(String s) {
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        return "$" + bytes.length + "\r\n" + s + "\r\n";
    }

    private static String array(String... items) {
        StringBuilder sb = new StringBuilder("*").append(items.length).append("\r\n");
        for (String i : items) sb.append(i);
        return sb.toString();
    }
}
