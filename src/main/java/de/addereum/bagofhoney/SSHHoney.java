package de.addereum.bagofhoney;

import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.security.ConnectionGuard;
import de.addereum.bagofhoney.security.LogSanitizer;
import de.addereum.bagofhoney.shell.CommandDispatcher;
import de.addereum.bagofhoney.shell.ShellContext;

import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.server.command.CommandLifecycle;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.session.ServerSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.apache.sshd.server.auth.keyboard.InteractiveChallenge;
import org.apache.sshd.server.auth.keyboard.KeyboardInteractiveAuthenticator;
import org.apache.sshd.scp.server.ScpCommandFactory;
import org.apache.sshd.sftp.server.SftpFileSystemAccessor;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;
import org.apache.sshd.sftp.server.SftpSubsystemProxy;
import org.apache.sshd.sftp.server.FileHandle;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.channels.Channel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.time.ZonedDateTime;
import java.util.*;
import java.util.concurrent.*;

public class SSHHoney {
    private static final Logger log = LoggerFactory.getLogger(SSHHoney.class);

    /** Hard cap for one interactive SSH session. */
    private static final int MAX_SESSION_MINUTES = envInt("HONEY_MAX_SESSION_MINUTES", 10);

    private final DBLogger dbLogger;
    private final MalwareFetcher malwareFetcher;
    private final ConnectionGuard guard;
    private final ExecutorService executor;
    private static final ScheduledExecutorService sessionLimiter = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "SSH-Session-Limiter");
        t.setDaemon(true);
        return t;
    });
    /** Sessions for which the guard currently holds a permit. */
    private final Set<ServerSession> guardedSessions = ConcurrentHashMap.newKeySet();
    private SshServer sshd;

    private static int envInt(String name, int def) {
        try {
            String v = System.getenv(name);
            return v == null || v.isBlank() ? def : Math.max(1, Integer.parseInt(v.trim()));
        } catch (NumberFormatException e) {
            return def;
        }
    }

    public SSHHoney(DBLogger dbLogger, MalwareFetcher malwareFetcher, ConnectionGuard guard) {
        this.dbLogger = dbLogger;
        this.malwareFetcher = malwareFetcher;
        this.guard = guard;
        this.executor = Executors.newFixedThreadPool(20, r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            return t;
        });
    }

    public void start(int port) throws Exception {
        sshd = SshServer.setUpDefaultServer();
        sshd.setPort(port);
        sshd.setKeyPairProvider(Utils.createSimpleHostKeyProvider());

        sshd.getProperties().put("idle-timeout", String.valueOf(TimeUnit.MINUTES.toMillis(2)));
        sshd.getProperties().put("auth-timeout", String.valueOf(TimeUnit.MINUTES.toMillis(1)));

        sshd.setPasswordAuthenticator((username, password, session) -> {
            if (!tryGuardSession(session)) {
                return false; // per-IP or global limit exceeded -> look like a failed login
            }
            logAuthAttempt(session, username, password);
            return true;
        });

        // Public key auth: accept any key (honeypot), but log the key fingerprint
        // so returning attackers / bot herders can be tracked across sessions.
        sshd.setPublickeyAuthenticator((username, key, session) -> {
            if (!tryGuardSession(session)) {
                return false;
            }
            String fp = null;
            try {
                fp = org.apache.sshd.common.config.keys.KeyUtils.getFingerPrint(key);
            } catch (Exception ignored) {}
            logAuthAttemptFp(session, username, fp);
            return true;
        });

        sshd.setKeyboardInteractiveAuthenticator(new KeyboardInteractiveAuthenticator() {
            @Override
            public InteractiveChallenge generateChallenge(ServerSession session, String username, String lang, String submethods) {
                InteractiveChallenge c = new InteractiveChallenge();
                c.setInteractionName("Password authentication");
                c.setInteractionInstruction("Please enter your password:");
                c.addPrompt("Password: ", false);
                return c;
            }

            @Override
            public boolean authenticate(ServerSession session, String username, List<String> responses) {
                if (!tryGuardSession(session)) {
                    return false;
                }
                String pw = (responses != null && !responses.isEmpty()) ? responses.get(0) : "(no-response)";
                logAuthAttempt(session, username, pw);
                return true;
            }
        });

        // SCP support (delegates all non-scp commands to our fake shell command factory)
        sshd.setCommandFactory(new ScpCommandFactory.Builder()
                .withDelegate((channel, command) -> new FakeExecCommand(command, executor, dbLogger, malwareFetcher, channel.getSession()))
                .build());

        // Shell
        sshd.setShellFactory(channel -> new FakeShellCommand(executor, dbLogger, malwareFetcher, channel.getSession()));

        // SFTP with upload capture: all SFTP file operations are redirected into
        // an isolated sandbox directory under /tmp; written files are hashed and
        // stored in the DB, then removed.
        SftpSubsystemFactory sftpFactory = new SftpSubsystemFactory.Builder()
                .withFileSystemAccessor(new UploadCaptureAccessor())
                .build();
        sshd.setSubsystemFactories(Collections.singletonList(sftpFactory));

        sshd.start();
        log.info("SSHHoney mock running on port {} (max {} min/session)", port, MAX_SESSION_MINUTES);
    }

    private boolean tryGuardSession(ServerSession session) {
        if (guardedSessions.contains(session)) {
            return true; // already admitted (e.g. password + keyboard-interactive)
        }
        String ip = clientIp(session);
        if (!guard.tryAcquire(ip)) {
            log.warn("Connection limit hit for {}, rejecting SSH auth", ip);
            Metrics.inc("bagofhoney_ratelimit_rejections_total");
            return false;
        }
        guardedSessions.add(session);
        session.addCloseFutureListener(future -> releaseGuard(session));
        return true;
    }

    private void releaseGuard(ServerSession session) {
        if (guardedSessions.remove(session)) {
            guard.release(clientIp(session));
        }
    }

    static String clientIp(ServerSession session) {
        return session.getClientAddress() instanceof InetSocketAddress
                ? ((InetSocketAddress) session.getClientAddress()).getAddress().getHostAddress()
                : String.valueOf(session.getClientAddress());
    }

    static int clientPort(ServerSession session) {
        return session.getClientAddress() instanceof InetSocketAddress
                ? ((InetSocketAddress) session.getClientAddress()).getPort() : -1;
    }

    private void logAuthAttempt(ServerSession session, String username, String password) {
        dbLogger.logAuthAttempt("SSH", clientIp(session), clientPort(session), username, password, session.getClientVersion());
    }

    private void logAuthAttemptFp(ServerSession session, String username, String keyFingerprint) {
        dbLogger.logAuthAttempt("SSH", clientIp(session), clientPort(session), username, "(publickey)", session.getClientVersion(), 0, keyFingerprint);
    }

    private static class FakeShellCommand implements Command, CommandLifecycle {
        private final ExecutorService exec;
        private final DBLogger dbLogger;
        private final MalwareFetcher malwareFetcher;
        private final ServerSession session;
        private InputStream in;
        private OutputStream out;
        private ExitCallback cb;
        private ScheduledFuture<?> sessionTimer;

        public FakeShellCommand(ExecutorService exec, DBLogger dbLogger, MalwareFetcher malwareFetcher, ServerSession session) {
            this.exec = exec;
            this.dbLogger = dbLogger;
            this.malwareFetcher = malwareFetcher;
            this.session = session;
        }

        @Override public void setInputStream(InputStream in) { this.in = in; }
        @Override public void setOutputStream(OutputStream out) { this.out = out; }
        @Override public void setErrorStream(OutputStream err) { }
        @Override public void setExitCallback(ExitCallback cb) { this.cb = cb; }

        @Override
        public void start(ChannelSession ch, Environment env) {
            exec.submit(() -> {
                long sessionId = 0;
                int cmdCount = 0;
                final String sessIp = clientIp(session);
                final StringBuilder transcript = new StringBuilder();
                try (PrintWriter pw = new PrintWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8), true)) {
                    String clientIp = clientIp(session);
                    int clientPort = clientPort(session);

                    sessionId = dbLogger.startSession("SSH", clientIp, clientPort, "(ssh)");
                    sessionTimer = scheduleSessionLimit(session);

                    ShellContext shellCtx = new ShellContext(clientIp, clientPort);
                    CommandDispatcher dispatcher = new CommandDispatcher(dbLogger, malwareFetcher, "SSH");
                    dispatcher.setSessionId(sessionId);

                    pw.print("Welcome to Ubuntu 20.04.4 LTS (Focal Fossa)\r\n");
                    pw.print("Last login: " + ZonedDateTime.now().minusMinutes(3) + "\r\n");
                    pw.print(getPrompt(shellCtx));
                    pw.flush();
                    StringBuilder sb = new StringBuilder();
                    List<String> history = new ArrayList<>();
                    int historyIndex = 0;
                    int cursorPos = 0;
                    int c;
                    while ((c = in.read()) != -1) {
                        if (c == 27) {
                            int next1 = in.read();
                            if (next1 == '[') {
                                int next2 = in.read();
                                if (next2 == 'A') { // UP
                                    if (historyIndex > 0) {
                                        historyIndex--;
                                        String histCmd = history.get(historyIndex);
                                        sb.setLength(0);
                                        sb.append(histCmd);
                                        cursorPos = sb.length();
                                        redrawLine(pw, shellCtx, sb, cursorPos);
                                    }
                                } else if (next2 == 'B') { // DOWN
                                    if (historyIndex < history.size() - 1) {
                                        historyIndex++;
                                        String histCmd = history.get(historyIndex);
                                        sb.setLength(0);
                                        sb.append(histCmd);
                                        cursorPos = sb.length();
                                        redrawLine(pw, shellCtx, sb, cursorPos);
                                    } else if (historyIndex == history.size() - 1 || historyIndex == history.size()) {
                                        historyIndex = history.size();
                                        sb.setLength(0);
                                        cursorPos = 0;
                                        redrawLine(pw, shellCtx, sb, cursorPos);
                                    }
                                } else if (next2 == 'C') { // RIGHT
                                    if (cursorPos < sb.length()) {
                                        cursorPos++;
                                        pw.print("\033[C");
                                        pw.flush();
                                    }
                                } else if (next2 == 'D') { // LEFT
                                    if (cursorPos > 0) {
                                        cursorPos--;
                                        pw.print("\033[D");
                                        pw.flush();
                                    }
                                }
                            }
                            continue;
                        }

                        if (c == '\r' || c == '\n') {
                            pw.print("\r\n");
                            pw.flush();
                            String line = sb.toString();
                            sb.setLength(0);
                            cursorPos = 0;

                            if (!line.trim().isEmpty()) {
                                history.add(line);
                                historyIndex = history.size();
                            }

                            String cmdLine = line.trim();

                            if (cmdLine.equalsIgnoreCase("exit") || cmdLine.equalsIgnoreCase("logout")) {
                                pw.print("logout\r\n");
                                shellCtx.close();
                                break;
                            }

                            if (!cmdLine.isEmpty()) {
                                cmdCount++;
                                transcript.append(getPrompt(shellCtx)).append(cmdLine).append('\n');
                                if (cmdLine.equals("history")) {
                                    dbLogger.logSshCommand("SSH", shellCtx.getClientIp(), shellCtx.getClientPort(), cmdLine, sessionId);
                                    for (int i = 0; i < history.size(); i++) {
                                        pw.print(String.format(" %4d  %s\r\n", i + 1, LogSanitizer.clean(history.get(i))));
                                    }
                                } else {
                                    String outStr = dispatcher.execute(cmdLine, shellCtx);
                                    transcript.append(outStr);
                                    pw.print(outStr);
                                }
                                if (transcript.length() > 1_000_000) {
                                    transcript.delete(0, transcript.length() - 512_000);
                                }
                            }

                            pw.print(getPrompt(shellCtx));
                            pw.flush();
                        } else if (c == 127 || c == '\b') {
                            if (cursorPos > 0) {
                                sb.deleteCharAt(cursorPos - 1);
                                cursorPos--;
                                redrawLine(pw, shellCtx, sb, cursorPos);
                            }
                        } else if (c == 3) {
                            pw.print("^C\r\n" + getPrompt(shellCtx));
                            pw.flush();
                            sb.setLength(0);
                            cursorPos = 0;
                            historyIndex = history.size();
                        } else if (c == 4) {
                            pw.print("logout\r\n");
                            shellCtx.close();
                            break;
                        } else if (c >= 32 && c <= 126) {
                            sb.insert(cursorPos, (char) c);
                            cursorPos++;
                            if (cursorPos == sb.length()) {
                                pw.print((char) c);
                                pw.flush();
                            } else {
                                redrawLine(pw, shellCtx, sb, cursorPos);
                            }
                        } else if (c == 9 || c == '\t') {
                            cursorPos = handleTabAutocomplete(pw, shellCtx, sb, cursorPos);
                        }
                    }
                } catch (Exception e) {
                    log.debug("shell IO end: {}", e.toString());
                } finally {
                    cancelSessionTimer();
                    try {
                        dbLogger.logTranscript(sessionId, sessIp, "SSH", transcript.toString());
                    } catch (Exception ignored) {}
                    dbLogger.endSession(sessionId, cmdCount);
                    if (cb != null) cb.onExit(0);
                }
            });
        }
        @Override public void destroy(ChannelSession ch) { }

        private ScheduledFuture<?> scheduleSessionLimit(ServerSession session) {
            return sessionLimiter.schedule(() -> {
                try {
                    session.close(true);
                } catch (Exception ignored) {}
            }, MAX_SESSION_MINUTES, TimeUnit.MINUTES);
        }

        private void cancelSessionTimer() {
            if (sessionTimer != null) sessionTimer.cancel(false);
        }

        private void redrawLine(PrintWriter pw, ShellContext ctx, StringBuilder sb, int cursorPos) {
            pw.print("\033[2K\r" + getPrompt(ctx) + sb.toString());
            int moves = sb.length() - cursorPos;
            if (moves > 0) {
                pw.print("\033[" + moves + "D");
            }
            pw.flush();
        }

        private int handleTabAutocomplete(PrintWriter pw, ShellContext ctx, StringBuilder sb, int cursorPos) {
            String current = sb.toString().substring(0, cursorPos);
            int lastSpace = current.lastIndexOf(' ');
            String lastWord = lastSpace != -1 ? current.substring(lastSpace + 1) : current;

            List<String> candidates = new ArrayList<>();
            if (lastSpace == -1) {
                String[] cmds = {"cd", "ls", "cat", "pwd", "whoami", "id", "uname", "echo", "export", "env", "mkdir", "touch", "rm", "nvidia-smi", "wget", "curl", "history", "exit", "logout"};
                for (String cmd : cmds) {
                    if (cmd.startsWith(lastWord)) candidates.add(cmd);
                }
            } else {
                try {
                    java.nio.file.Path targetDir = ctx.getCurrentDir();
                    String prefix = lastWord;
                    int slashIdx = lastWord.lastIndexOf('/');
                    if (slashIdx != -1) {
                        String dirPart = lastWord.substring(0, slashIdx);
                        if (dirPart.isEmpty()) dirPart = "/";
                        targetDir = ctx.resolvePath(dirPart);
                        prefix = lastWord.substring(slashIdx + 1);
                    }
                    if (Files.isDirectory(targetDir)) {
                        try (java.util.stream.Stream<Path> stream = Files.list(targetDir)) {
                            for (Path p : stream.collect(java.util.stream.Collectors.toList())) {
                                String name = p.getFileName().toString();
                                if (name.startsWith(prefix)) {
                                    if (Files.isDirectory(p)) name += "/";
                                    candidates.add(name);
                                }
                            }
                        }
                    }
                } catch (Exception e) {}
            }

            if (candidates.isEmpty()) return cursorPos;

            if (candidates.size() == 1) {
                String match = candidates.get(0);
                String prefix = lastSpace != -1 && lastWord.lastIndexOf('/') != -1 ? lastWord.substring(lastWord.lastIndexOf('/') + 1) : lastWord;
                String toAdd = match.substring(prefix.length());
                if (lastSpace == -1 && !toAdd.endsWith("/")) toAdd += " ";
                sb.insert(cursorPos, toAdd);
                int newPos = cursorPos + toAdd.length();
                redrawLine(pw, ctx, sb, newPos);
                return newPos;
            } else {
                String lcp = candidates.get(0);
                for (int i = 1; i < candidates.size(); i++) {
                    String s = candidates.get(i);
                    int j = 0;
                    while (j < lcp.length() && j < s.length() && lcp.charAt(j) == s.charAt(j)) j++;
                    lcp = lcp.substring(0, j);
                }
                String prefix = lastSpace != -1 && lastWord.lastIndexOf('/') != -1 ? lastWord.substring(lastWord.lastIndexOf('/') + 1) : lastWord;

                if (lcp.length() > prefix.length()) {
                    String toAdd = lcp.substring(prefix.length());
                    sb.insert(cursorPos, toAdd);
                    int newPos = cursorPos + toAdd.length();
                    redrawLine(pw, ctx, sb, newPos);
                    return newPos;
                } else {
                    pw.print("\r\n");
                    for (String c : candidates) pw.print(c + "  ");
                    pw.print("\r\n");
                    pw.print(getPrompt(ctx) + sb.toString());
                    int moves = sb.length() - cursorPos;
                    if (moves > 0) pw.print("\033[" + moves + "D");
                    pw.flush();
                    return cursorPos;
                }
            }
        }

        private String getPrompt(ShellContext ctx) {
            String dir = ctx.getCurrentDir().toString();
            if (dir.equals("/root")) dir = "~";
            return ctx.getEnvVars().getOrDefault("USER", "root") + "@k8s-worker-5:" + dir + "# ";
        }
    }

    private static class FakeExecCommand implements Command, CommandLifecycle {
        private final String cmd;
        private final ExecutorService exec;
        private final DBLogger dbLogger;
        private final MalwareFetcher malwareFetcher;
        private final ServerSession session;
        private OutputStream out;
        private ExitCallback cb;

        FakeExecCommand(String cmd, ExecutorService exec, DBLogger dbLogger, MalwareFetcher malwareFetcher, ServerSession session) {
            this.cmd = cmd;
            this.exec = exec;
            this.dbLogger = dbLogger;
            this.malwareFetcher = malwareFetcher;
            this.session = session;
        }

        @Override public void setInputStream(InputStream in) { }
        @Override public void setOutputStream(OutputStream out) { this.out = out; }
        @Override public void setErrorStream(OutputStream err) { }
        @Override public void setExitCallback(ExitCallback cb) { this.cb = cb; }

        @Override
        public void start(ChannelSession ch, Environment env) {
            exec.submit(() -> {
                try (PrintWriter pw = new PrintWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8), true)) {
                    String clientIp = clientIp(session);
                    int clientPort = clientPort(session);

                    ShellContext shellCtx = new ShellContext(clientIp, clientPort);
                    CommandDispatcher dispatcher = new CommandDispatcher(dbLogger, malwareFetcher, "SSH");

                    pw.print(dispatcher.execute(cmd, shellCtx));
                    shellCtx.close();
                } catch (Exception ignored) { }
                finally { if (cb != null) cb.onExit(127); }
            });
        }
        @Override public void destroy(ChannelSession ch) { }
    }

    /**
     * Redirects every SFTP path into an isolated sandbox directory and captures
     * files written by the attacker (hashed + stored in file_uploads).
     */
    static class UploadCaptureAccessor implements SftpFileSystemAccessor {
        private static final Path SANDBOX_ROOT = Paths.get("/tmp/honey-uploads");
        private static final int MAX_CAPTURE_SIZE = 10 * 1024 * 1024;

        @Override
        public Path resolveLocalFilePath(SftpSubsystemProxy subsystem, Path localPath, String remotePath) {
            try {
                String ip = clientIp(subsystem.getSession());
                String safeIp = ip.replaceAll("[^0-9a-fA-F.:]", "_");
                String name = sanitizeUploadName(remotePath);
                Path sandbox = SANDBOX_ROOT.resolve(safeIp).resolve(name).normalize();
                if (!sandbox.startsWith(SANDBOX_ROOT)) {
                    return localPath; // traversal attempt: leave untouched (fails on read-only fs)
                }
                Files.createDirectories(sandbox.getParent());
                return sandbox;
            } catch (Exception e) {
                return localPath;
            }
        }

        @Override
        public void closeFile(SftpSubsystemProxy subsystem, FileHandle fileHandle, Path file,
                              String fileName, Channel channel, Set<? extends java.nio.file.OpenOption> openOptions) {
            try {
                boolean written = openOptions != null && (openOptions.contains(StandardOpenOption.WRITE)
                        || openOptions.contains(StandardOpenOption.CREATE) || openOptions.contains(StandardOpenOption.APPEND));
                if (!written || file == null || !file.startsWith(SANDBOX_ROOT)) return;
                if (!Files.exists(file)) return;
                long size = Files.size(file);
                if (size == 0) return;
                if (size > MAX_CAPTURE_SIZE) {
                    log.warn("SFTP upload '{}' ({} bytes) exceeds capture limit, dropping", fileName, size);
                    Files.deleteIfExists(file);
                    return;
                }
                byte[] content = Files.readAllBytes(file);
                String ip = clientIp(subsystem.getSession());
                dbLoggerOf().logFileUpload(ip, sanitizeUploadName(fileName), size, content);
                Files.deleteIfExists(file);
            } catch (Exception e) {
                log.debug("SFTP upload capture failed: {}", e.toString());
            }
        }

        // DBLogger is passed statically to avoid threading it through the factory builder
        private static DBLogger dbLoggerOf() {
            return UPLOAD_DB;
        }
        static void setDbLogger(DBLogger db) {
            UPLOAD_DB = db;
        }
        private static DBLogger UPLOAD_DB;
    }

    static String sanitizeUploadName(String remotePath) {
        String name = remotePath == null ? "upload.bin" : remotePath;
        name = name.replace('\\', '/');
        int idx = name.lastIndexOf('/');
        if (idx != -1) name = name.substring(idx + 1);
        name = name.replaceAll("[^A-Za-z0-9._\\-]", "_");
        while (name.startsWith("..")) name = name.substring(2);
        if (name.isBlank()) name = "upload.bin";
        if (name.length() > 255) name = name.substring(name.length() - 255);
        return name;
    }

    public void stop() {
        try {
            executor.shutdownNow();
            sessionLimiter.shutdownNow();
            if (sshd != null) sshd.stop(true);
        } catch (Exception ignored) { }
    }

    public static void main(String[] a) throws Exception {
        String jdbc = System.getenv().getOrDefault("HONEY_JDBC", "jdbc:postgresql://127.0.0.1:5432/honey");
        String user = System.getenv().getOrDefault("HONEY_DB_USER", "honey");
        String pass = System.getenv().getOrDefault("HONEY_DB_PASS", "honey");
        int port = Integer.parseInt(System.getenv().getOrDefault("SSH_PORT", "2222"));
        DBLogger dbLogger = new DBLogger(jdbc, user, pass);
        MalwareFetcher mf = new MalwareFetcher(dbLogger);
        UploadCaptureAccessor.setDbLogger(dbLogger);
        SSHHoney s = new SSHHoney(dbLogger, mf, ConnectionGuard.fromEnv("HONEY_MAX_CONN_PER_IP", "HONEY_MAX_CONN_TOTAL", 3, 200));
        s.start(port);
        Thread.currentThread().join();
    }
}
