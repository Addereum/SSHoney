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

        Response response = route(path, method);
        byte[] resp = response.body.getBytes(StandardCharsets.UTF_8);
        try {
            ex.getResponseHeaders().set("Content-Type", response.contentType);
            ex.getResponseHeaders().set("Server", "nginx/1.18.0 (Ubuntu)");
            ex.sendResponseHeaders(response.status, resp.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(resp);
            }
        } catch (Exception ignored) {
        } finally {
            guard.release(ip);
        }
    }

    static final class Response {
        final int status;
        final String contentType;
        final String body;
        Response(int status, String contentType, String body) {
            this.status = status;
            this.contentType = contentType;
            this.body = body;
        }
    }

    /** Package-private for unit testing. */
    Response route(String path, String method) {
        String p = path.toLowerCase();

        if (p.contains("wp-login") || p.contains("/login") || p.contains("sign-in") || p.contains("admin")
                || p.contains("/phpmyadmin") || p.contains("/pma")) {
            return new Response(200, "text/html; charset=utf-8", loginPage(path));
        }
        if (p.endsWith("/.env") || p.endsWith("/.env.bak") || p.endsWith("/.env.production")) {
            return new Response(200, "text/plain; charset=utf-8",
                    "APP_NAME=InternalPortal\n"
                  + "APP_KEY=base64:R4nd0mV4lu3F0rL4rv4v31Pr0j3ct\n"
                  + "APP_ENV=production\nAPP_DEBUG=true\n"
                  + "DB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=app_prod\nDB_USERNAME=app_user\nDB_PASSWORD=Pr0d-Sup3rS3cret!\n"
                  + "REDIS_HOST=127.0.0.1\nREDIS_PORT=6379\n"
                  + "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=EXAMPLE_HONEYPOT_SECRET_KEY_000000\n"
                  + "MAIL_HOST=smtp.internal.local\nMAIL_USERNAME=noreply@internal.local\nMAIL_PASSWORD=MailS3cret2026!\n");
        }
        if (p.endsWith("/.git/config")) {
            return new Response(200, "text/plain; charset=utf-8",
                    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
                  + "[remote \"origin\"]\n\turl = git@git.internal.local:devops/prod-portal.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
                  + "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n");
        }
        if (p.endsWith("/.git/head")) {
            return new Response(200, "text/plain; charset=utf-8", "ref: refs/heads/main\n");
        }
        if (p.contains("wp-config.php") || p.endsWith("/config.php.bak")) {
            return new Response(200, "text/plain; charset=utf-8",
                    "<?php\ndefine('DB_NAME', 'wp_prod');\ndefine('DB_USER', 'wp_admin');\n"
                  + "define('DB_PASSWORD', 'WpPr0d#2026!');\ndefine('DB_HOST', '127.0.0.1');\n");
        }
        if (p.endsWith("/phpinfo.php") || p.endsWith("/info.php")) {
            return new Response(200, "text/html; charset=utf-8",
                    "<!DOCTYPE html><html><head><title>PHP 8.1.27 - phpinfo()</title></head><body>"
                  + "<h1>PHP Version 8.1.27</h1><table><tr><td>System</td><td>Linux k8s-worker-5 5.4.0-104-generic x86_64</td></tr>"
                  + "<tr><td>DOCUMENT_ROOT</td><td>/var/www/html</td></tr></table></body></html>\n");
        }
        if (p.endsWith("/xmlrpc.php")) {
            return new Response(200, "text/xml; charset=utf-8",
                    "XML-RPC server accepts POST requests only.\n");
        }
        if (p.equals("/robots.txt")) {
            return new Response(200, "text/plain; charset=utf-8",
                    "User-agent: *\nDisallow: /admin\nDisallow: /backup/\nDisallow: /actuator/\nDisallow: /.env\n");
        }
        if (p.contains("/actuator")) {
            if (p.endsWith("/actuator/env")) {
                return new Response(200, "application/json; charset=utf-8",
                        "{\"activeProfiles\":[\"prod\"],\"propertySources\":[{"
                      + "\"name\":\"systemProperties\",\"properties\":{\"DB_PASSWORD\":{\"value\":\"Pr0d-Sup3rS3cret!\"},"
                      + "\"AWS_SECRET_ACCESS_KEY\":{\"value\":\"EXAMPLE_HONEYPOT_SECRET_KEY_000000\"}}}]}");
            }
            return new Response(200, "application/json; charset=utf-8",
                    "{\"_links\":{\"self\":{\"href\":\"http://localhost/actuator\"},"
                  + "\"env\":{\"href\":\"http://localhost/actuator/env\"},"
                  + "\"heapdump\":{\"href\":\"http://localhost/actuator/heapdump\"}}}");
        }
        if (p.equals("/") || p.equals("/index.html")) {
            return new Response(200, "text/html; charset=utf-8", indexPage());
        }
        return new Response(404, "text/html; charset=utf-8",
                "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1><hr>nginx/1.18.0 (Ubuntu)</body></html>\n");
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
