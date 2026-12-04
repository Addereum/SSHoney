package de.addereum.bagofhoney.http;

import com.sun.net.httpserver.HttpExchange;
import de.addereum.bagofhoney.DBLogger;
import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.security.ConnectionGuard;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;

/**
 * Fake unauthenticated Docker API on port 2375. This is one of the most
 * hunted misconfigurations on the internet: scanners that find an open
 * Docker API immediately try /version, /info, /containers/json and
 * privileged container creation. Everything is logged, nothing is real.
 */
public class DockerApiHoney {

    private static final Logger log = LoggerFactory.getLogger(DockerApiHoney.class);
    private final DBLogger dbLogger;
    private final ConnectionGuard guard;
    private com.sun.net.httpserver.HttpServer server;

    public DockerApiHoney(DBLogger dbLogger, ConnectionGuard guard) {
        this.dbLogger = dbLogger;
        this.guard = guard;
    }

    public void start(int port) throws IOException {
        server = com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("0.0.0.0", port), 64);
        server.createContext("/", this::handle);
        server.setExecutor(Executors.newFixedThreadPool(8, r -> {
            Thread t = new Thread(r, "DockerApi-Honey");
            t.setDaemon(true);
            return t;
        }));
        server.start();
        log.info("Docker API honeypot listening on port {} (unauthenticated, like the real thing)", port);
    }

    public void stop() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
    }

    private void handle(HttpExchange ex) throws IOException {
        String ip = ex.getRemoteAddress() != null ? ex.getRemoteAddress().getAddress().getHostAddress() : "unknown";
        int port = ex.getRemoteAddress() != null ? ex.getRemoteAddress().getPort() : -1;
        String method = ex.getRequestMethod();
        String path = ex.getRequestURI().getPath();
        Metrics.inc("bagofhoney_dockerapi_requests_total");

        if (!guard.tryAcquire(ip)) {
            try { ex.close(); } catch (Exception ignored) {}
            return;
        }

        String body = "";
        try {
            body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if (body.length() > 4096) body = body.substring(0, 4096);
        } catch (Exception ignored) {}

        if (dbLogger != null) dbLogger.logHttp(ip, port, method, path, "", "docker-client", body);

        // POST to /containers/create with privileged/bind mounts is the crown jewel
        if (method.equalsIgnoreCase("POST") && (body.contains("\"Privileged\":true") || body.contains("/etc/root") || body.contains("/:/host"))) {
            if (dbLogger != null) {
                dbLogger.getNotifier().addAlert(String.format(
                        "🚨 [DOCKER-API] %s tried privileged container: %s", ip, body.replace("\n", " ")));
            }
        }

        String response = route(path);
        byte[] resp = response.getBytes(StandardCharsets.UTF_8);
        try {
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.getResponseHeaders().set("Api-Version", "1.43");
            ex.getResponseHeaders().set("Docker-Experimental", "false");
            ex.sendResponseHeaders(200, resp.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(resp);
            }
        } catch (Exception ignored) {
        } finally {
            guard.release(ip);
        }
    }

    private String route(String path) {
        // strip /v1.xx prefix
        String p = path.replaceAll("^/v1\\.\\d+", "");
        switch (p) {
            case "/_ping":
            case "":
                return "OK";
            case "/version":
                return "{\"Platform\":{\"Name\":\"Docker Engine - Community\"},\"Components\":[{\"Name\":\"Engine\",\"Version\":\"24.0.7\"}],"
                     + "\"Version\":\"24.0.7\",\"ApiVersion\":\"1.43\",\"MinAPIVersion\":\"1.12\",\"GitCommit\":\"afdd53b\","
                     + "\"GoVersion\":\"go1.20.10\",\"Os\":\"linux\",\"Arch\":\"amd64\",\"KernelVersion\":\"5.4.0-104-generic\","
                     + "\"BuildTime\":\"2024-01-04T14:10:00.000000000+00:00\"}";
            case "/info":
                return "{\"ID\":\"L4TQ:JN2K:7XWP:AE3D:Q8VB:M1CS:HY60:PZ4T:K9RE:2WUF:X7OG:DM3L\","
                     + "\"Containers\":4,\"ContainersRunning\":4,\"ContainersPaused\":0,\"ContainersStopped\":0,"
                     + "\"Images\":12,\"Driver\":\"overlay2\",\"OperatingSystem\":\"Ubuntu 20.04.4 LTS\","
                     + "\"OSType\":\"linux\",\"Architecture\":\"x86_64\",\"NCPU\":8,\"MemTotal\":33668341760,"
                     + "\"ServerVersion\":\"24.0.7\",\"Name\":\"k8s-worker-5\",\"DockerRootDir\":\"/var/lib/docker\"}";
            case "/containers/json":
                return "[" +
                       "{\"Id\":\"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2\",\"Names\":[\"/redis-cache\"],\"Image\":\"redis:alpine\",\"State\":\"running\",\"Ports\":[{\"PrivatePort\":6379,\"PublicPort\":6379,\"Type\":\"tcp\"}]}," +
                       "{\"Id\":\"b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c\",\"Names\":[\"/nginx-proxy\"],\"Image\":\"nginx:latest\",\"State\":\"running\",\"Ports\":[{\"PrivatePort\":80,\"PublicPort\":80,\"Type\":\"tcp\"}]}," +
                       "{\"Id\":\"c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3\",\"Names\":[\"/bitcoin-node\"],\"Image\":\"bitcoin/bitcoin:0.21\",\"State\":\"running\"}," +
                       "{\"Id\":\"d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d\",\"Names\":[\"/mysql-db\"],\"Image\":\"mysql:5.7\",\"State\":\"running\"}" +
                       "]";
            case "/images/json":
                return "[" +
                       "{\"RepoTags\":[\"redis:alpine\"],\"Id\":\"sha256:a1b2c3d4e5f6...\",\"Created\":1672531200,\"Size\":34176000}," +
                       "{\"RepoTags\":[\"nginx:latest\"],\"Id\":\"sha256:b2c3d4e5f6a1...\",\"Created\":1672444800,\"Size\":187456000}" +
                       "]";
            default:
                if (p.startsWith("/containers/") || p.startsWith("/exec") || p.startsWith("/networks") || p.startsWith("/volumes")) {
                    return "{\"message\":\"simulated\"}";
                }
                return "{\"message\":\"page not found\"}";
        }
    }
}
