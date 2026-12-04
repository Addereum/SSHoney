package de.addereum.bagofhoney.metrics;

import com.sun.net.httpserver.HttpServer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.LongAdder;

/**
 * Minimal Prometheus-style metrics registry plus HTTP exposition endpoint
 * (GET /metrics). No external dependencies.
 */
public final class Metrics {

    private static final Logger log = LoggerFactory.getLogger(Metrics.class);
    private static final Map<String, LongAdder> COUNTERS = new LinkedHashMap<>();
    private static HttpServer server;

    public static synchronized void inc(String name) {
        COUNTERS.computeIfAbsent(name, k -> new LongAdder()).increment();
    }

    /**
     * Increment a counter with a single label, e.g.
     * inc("bagofhoney_commands_total", "protocol", "SSH") -> series
     * bagofhoney_commands_total{protocol="SSH"}.
     */
    public static synchronized void inc(String name, String labelName, String labelValue) {
        String safe = labelValue == null ? "unknown"
                : labelValue.replaceAll("[^A-Za-z0-9_-]", "_");
        String key = name + "{" + labelName + "=\"" + safe + "\"}";
        COUNTERS.computeIfAbsent(key, k -> new LongAdder()).increment();
    }

    public static long value(String name) {
        LongAdder a = COUNTERS.get(name);
        return a == null ? 0 : a.sum();
    }

    public static synchronized void start(int port) {
        if (server != null) return;
        try {
            server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
            server.createContext("/metrics", exchange -> {
                byte[] body = render().getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(body);
                }
            });
            server.createContext("/", exchange -> {
                byte[] body = "BagOfHoney metrics: GET /metrics\n".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(body);
                }
            });
            server.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(2, r -> {
                Thread t = new Thread(r, "Metrics-HTTP");
                t.setDaemon(true);
                return t;
            }));
            server.start();
            log.info("Metrics endpoint listening on port {} (/metrics)", port);
        } catch (Exception e) {
            log.error("Failed to start metrics endpoint: {}", e.getMessage());
        }
    }

    public static synchronized void stop() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
    }

    public static String render() {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, LongAdder> e : COUNTERS.entrySet()) {
            String name = e.getKey();
            String base = name.contains("{") ? name.substring(0, name.indexOf('{')) : name;
            sb.append("# TYPE ").append(base).append(" counter\n");
            sb.append(name).append(' ').append(e.getValue().sum()).append('\n');
        }
        return sb.toString();
    }
}
