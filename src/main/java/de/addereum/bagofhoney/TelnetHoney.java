package de.addereum.bagofhoney;

import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.security.ConnectionGuard;
import de.addereum.bagofhoney.security.LogSanitizer;
import de.addereum.bagofhoney.shell.CommandDispatcher;
import de.addereum.bagofhoney.shell.ShellContext;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class TelnetHoney {
    private static final Logger log = LoggerFactory.getLogger(TelnetHoney.class);
    private static final int MAX_LOGIN_ATTEMPTS = 3;

    private final DBLogger dbLogger;
    private final MalwareFetcher malwareFetcher;
    private final ConnectionGuard guard;
    private final ExecutorService executor;
    private volatile boolean running = true;
    private ServerSocket serverSocket;

    public TelnetHoney(DBLogger dbLogger, MalwareFetcher malwareFetcher, ConnectionGuard guard) {
        this.dbLogger = dbLogger;
        this.malwareFetcher = malwareFetcher;
        this.guard = guard;
        this.executor = Executors.newFixedThreadPool(30, r -> {
            Thread t = new Thread(r, "Telnet-Handler");
            t.setDaemon(true);
            return t;
        });
    }

    public void start(int port) {
        executor.submit(() -> {
            try {
                serverSocket = new ServerSocket(port, 128);
                log.info("Telnet honeypot listening on {}", port);
                while (running) {
                    Socket s = serverSocket.accept();
                    executor.submit(() -> handleTelnetClient(s));
                }
            } catch (Exception e) {
                if (running) {
                    log.error("Telnet listener error", e);
                }
            }
        });
    }

    private void handleTelnetClient(Socket s) {
        String clientIp = s.getInetAddress().getHostAddress();
        int clientPort = s.getPort();

        if (!guard.tryAcquire(clientIp)) {
            log.warn("Connection limit hit for {}, closing Telnet connection", clientIp);
            Metrics.inc("bagofhoney_ratelimit_rejections_total");
            try { s.close(); } catch (Exception ignored) {}
            return;
        }

        try (s;
             InputStream in = s.getInputStream();
             OutputStream out = s.getOutputStream();
             BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
             PrintWriter writer = new PrintWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8), true)) {

            s.setSoTimeout(60000); // 1 minute timeout

            writer.print("Ubuntu 20.04 LTS\r\n\r\nUsername: ");
            writer.flush();

            String username = null;
            String password = null;
            for (int attempt = 0; attempt < MAX_LOGIN_ATTEMPTS; attempt++) {
                String user = reader.readLine();
                if (user == null) return;
                writer.print("Password: ");
                writer.flush();
                String pass = reader.readLine();
                if (pass == null) return;
                username = user;
                password = pass;

                dbLogger.logAuthAttempt("TELNET", clientIp, clientPort,
                        LogSanitizer.cleanTruncate(username, 64), LogSanitizer.cleanTruncate(password, 128), "Telnet-Client");
                break; // honeypot always lets them in on the first try
            }

            long sessionId = dbLogger.startSession("TELNET", clientIp, clientPort,
                    LogSanitizer.cleanTruncate(username == null ? "(telnet)" : username, 64));
            int cmdCount = 0;

            writer.print("\r\nWelcome to Ubuntu 20.04.4 LTS (Focal Fossa)\r\n");
            writer.print("Last login: Wed Mar  2 19:02:41 2022 from 192.168.1.100\r\n");

            ShellContext shellCtx = new ShellContext(clientIp, clientPort);
            CommandDispatcher dispatcher = new CommandDispatcher(dbLogger, malwareFetcher, "TELNET");
            dispatcher.setSessionId(sessionId);

            final StringBuilder transcript = new StringBuilder();
            try {
                while (running) {
                    writer.print(getPrompt(shellCtx));
                    writer.flush();

                    String line = reader.readLine();
                    if (line == null) break;

                    String cmd = line.trim();
                    if (cmd.isEmpty()) continue;

                    // Scanners spraying HTTP/TLS at port 23: log as payload, don't run the shell
                    if (de.addereum.bagofhoney.security.NoiseFilter.isNoise(cmd)) {
                        dbLogger.logTcpPayload(clientIp, clientPort, 2323, cmd.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                        continue;
                    }

                    cmdCount++;
                    transcript.append(getPrompt(shellCtx)).append(cmd).append('\n');

                    if (cmd.equalsIgnoreCase("exit") || cmd.equalsIgnoreCase("logout") || cmd.equalsIgnoreCase("quit")) {
                        writer.print("logout\r\n");
                        shellCtx.close();
                        break;
                    }

                    String outStr = dispatcher.execute(cmd, shellCtx);
                    transcript.append(outStr);
                    writer.print(outStr);
                    if (transcript.length() > 1_000_000) {
                        transcript.delete(0, transcript.length() - 512_000);
                    }
                }
            } finally {
                try {
                    dbLogger.logTranscript(sessionId, clientIp, "TELNET", transcript.toString());
                } catch (Exception ignored) {}
                dbLogger.endSession(sessionId, cmdCount);
            }

        } catch (Exception e) {
            log.debug("Telnet client error {}: {}", LogSanitizer.clean(clientIp), e.getMessage());
        } finally {
            guard.release(clientIp);
        }
    }

    private String getPrompt(ShellContext ctx) {
        String dir = ctx.getCurrentDir().toString();
        if (dir.equals("/root")) dir = "~";
        return ctx.getEnvVars().getOrDefault("USER", "root") + "@k8s-worker-5:" + dir + "# ";
    }

    public void stop() {
        running = false;
        try {
            if (serverSocket != null) serverSocket.close();
        } catch (Exception ignored) {}
        executor.shutdownNow();
    }
}
