package de.addereum.bagofhoney.http;

import com.sun.net.httpserver.HttpExchange;
import de.addereum.bagofhoney.DBLogger;
import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.security.ConnectionGuard;
import de.addereum.bagofhoney.security.LogSanitizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * HTTP honeypot: lures scanners and credential-stuffing bots with a fake
 * admin login, juicy file paths (.env, wp-login.php, actuator, ...) and
 * logs every request (method, path, user-agent, body) to the database.
 */
public class HttpHoney {

    private static final Logger log = LoggerFactory.getLogger(HttpHoney.class);
    private final DBLogger dbLogger;
    private final ConnectionGuard guard;
    private com.sun.net.httpserver.HttpServer server;

    public HttpHoney(DBLogger dbLogger, ConnectionGuard guard) {
        this.dbLogger = dbLogger;
        this.guard = guard;
    }

    public void start(int port) throws IOException {
        server = com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("0.0.0.0", port), 256);
        server.createContext("/", this::handle);
        ThreadFactory tf = new ThreadFactory() {
            private final AtomicInteger n = new AtomicInteger();
            @Override public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "HttpHoney-" + n.incrementAndGet());
                t.setDaemon(true);
                return t;
            }
        };
        server.setExecutor(Executors.newFixedThreadPool(16, tf));
        server.start();
        log.info("HTTP honeypot listening on port {}", port);
    }

    public void stop() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
    }

    private void handle(HttpExchange ex) throws IOException {
        String ip = ex.getRemoteAddress() != null
                ? ex.getRemoteAddress().getAddress().getHostAddress() : "unknown";
        int port = ex.getRemoteAddress() != null ? ex.getRemoteAddress().getPort() : -1;
        String method = ex.getRequestMethod();
        String path = ex.getRequestURI().getPath();
        String query = ex.getRequestURI().getQuery() == null ? "" : ex.getRequestURI().getQuery();
        String ua = ex.getRequestHeaders().getFirst("User-Agent") == null
                ? "" : ex.getRequestHeaders().getFirst("User-Agent");

        Metrics.inc("bagofhoney_http_requests_total");

        if (!guard.tryAcquire(ip)) {
            try { ex.close(); } catch (Exception ignored) {}
            return;
        }

        String body = "";
        try {
            body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if (body.length() > 4096) body = body.substring(0, 4096);
        } catch (Exception ignored) {}

        // Credentials posted to the fake login end up in the auth log too
        if (method.equalsIgnoreCase("POST")) {
            String user = extractParam(body, "username", "user", "log", "email", "login");
            String pass = extractParam(body, "password", "pass", "pwd");
            dbLogger.logAuthAttempt("HTTP", ip, port, user, pass, ua);
        }

        dbLogger.logHttp(ip, port, method, path, query, ua, body);

        String response = route(path, method);
        byte[] resp = response.getBytes(StandardCharsets.UTF_8);
        try {
            ex.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            ex.getResponseHeaders().set("Server", "nginx/1.18.0 (Ubuntu)");
            ex.sendResponseHeaders(200, resp.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(resp);
            }
        } catch (Exception ignored) {
        } finally {
            guard.release(ip);
        }
    }

    private String route(String path, String method) {
        String p = path.toLowerCase();

        if (p.contains("wp-login") || p.contains("/login") || p.contains("sign-in") || p.contains("admin")) {
            return loginPage(path);
        }
        if (p.endsWith("/.env")) {
            return "APP_KEY=base64:R4nd0mV4lu3F0rL4rv4v31Pr0j3ct\n"
                 + "APP_ENV=production\n"
                 + "DB_HOST=127.0.0.1\nDB_DATABASE=app_prod\nDB_USERNAME=app_user\nDB_PASSWORD=Pr0d-Sup3rS3cret!\n"
                 + "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
                 + "STRIPE_SECRET_KEY=sk_live_51MxgFakeKey0000111\n";
        }
        if (p.contains("/actuator")) {
            if (p.endsWith("/actuator/env")) {
                return "{\"activeProfiles\":[\"prod\"],\"propertySources\":[{"
                     + "\"name\":\"systemProperties\",\"properties\":{\"DB_PASSWORD\":{\"value\":\"Pr0d-Sup3rS3cret!\"},"
                     + "\"AWS_SECRET_ACCESS_KEY\":{\"value\":\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"}}}]}";
            }
            return "{\"_links\":{\"self\":{\"href\":\"http://localhost/actuator\"},"
                 + "\"env\":{\"href\":\"http://localhost/actuator/env\"},"
                 + "\"heapdump\":{\"href\":\"http://localhost/actuator/heapdump\"}}}";
        }
        if (p.contains("/phpmyadmin") || p.contains("/pma")) {
            return loginPage(path);
        }
        if (p.contains(".git")) {
            return "404 page not found\n";
        }
        if (p.equals("/") || p.equals("/index.html")) {
            return indexPage();
        }
        return "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1><hr>nginx/1.18.0 (Ubuntu)</body></html>\n";
    }

    private String indexPage() {
        return "<html><head><title>Company Dashboard</title></head><body>"
             + "<h1>Internal Company Dashboard</h1><p>Authorized personnel only.</p>"
             + "<a href=\"/admin\">Admin Panel</a>"
             + "</body></html>\n";
    }

    private String loginPage(String path) {
        return "<!DOCTYPE html><html><head><title>Login</title></head><body>"
             + "<h2>Sign in</h2>"
             + "<form method=\"POST\" action=\"" + LogSanitizer.clean(path) + "\">"
             + "<input name=\"username\" placeholder=\"Username\"><br>"
             + "<input name=\"password\" type=\"password\" placeholder=\"Password\"><br>"
             + "<button type=\"submit\">Login</button>"
             + "</form></body></html>\n";
    }

    private String extractParam(String body, String... keys) {
        if (body == null || body.isEmpty()) return "";
        for (String k : keys) {
            String[] patterns = { k + "=", k.toUpperCase() + "=" };
            for (String pat : patterns) {
                int idx = body.indexOf(pat);
                if (idx >= 0) {
                    int start = idx + pat.length();
                    int end = start;
                    while (end < body.length() && body.charAt(end) != '&' && body.charAt(end) != '\n' && body.charAt(end) != '\r') {
                        end++;
                    }
                    String val = body.substring(start, end);
                    try {
                        return java.net.URLDecoder.decode(val, StandardCharsets.UTF_8);
                    } catch (Exception e) {
                        return val;
                    }
                }
            }
        }
        return "";
    }
}
