package de.addereum.bagofhoney;

import de.addereum.bagofhoney.shell.CommandDispatcher;
import de.addereum.bagofhoney.shell.ShellContext;

import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.server.command.CommandFactory;
import org.apache.sshd.server.command.CommandLifecycle;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.session.ServerSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.apache.sshd.server.auth.password.PasswordAuthenticator;
import org.apache.sshd.server.auth.keyboard.KeyboardInteractiveAuthenticator;
import org.apache.sshd.server.auth.keyboard.InteractiveChallenge;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.util.List;
import java.util.concurrent.*;

public class SSHHoney {
    private static final Logger log = LoggerFactory.getLogger(SSHHoney.class);
    private final DBLogger dbLogger;
    private final MalwareFetcher malwareFetcher;
    private final ExecutorService executor;

    public SSHHoney(DBLogger dbLogger, MalwareFetcher malwareFetcher) {
        this.dbLogger = dbLogger;
        this.malwareFetcher = malwareFetcher;
        this.executor = Executors.newFixedThreadPool(20, r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            return t;
        });
    }

    public void start(int port) throws Exception {
        SshServer sshd = SshServer.setUpDefaultServer();
        sshd.setPort(port);
        sshd.setKeyPairProvider(Utils.createSimpleHostKeyProvider());

        sshd.getProperties().put("idle-timeout", String.valueOf(TimeUnit.MINUTES.toMillis(2)));
        sshd.getProperties().put("auth-timeout", String.valueOf(TimeUnit.MINUTES.toMillis(1)));

        sshd.setPasswordAuthenticator((username, password, session) -> {
            logAuthAttempt(session, username, password);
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
                String pw = (responses != null && !responses.isEmpty()) ? responses.get(0) : "(no-response)";
                logAuthAttempt(session, username, pw);
                return true;
            }
        });

        sshd.setCommandFactory((channel, command) -> new FakeExecCommand(command, executor, dbLogger, malwareFetcher, channel.getSession()));
        sshd.setShellFactory(channel -> new FakeShellCommand(executor, dbLogger, malwareFetcher, channel.getSession()));

        sshd.start();
        log.info("SSHHoney mock running on port {}", port);
    }

    private void logAuthAttempt(ServerSession session, String username, String password) {
        String client = session.getClientAddress() instanceof InetSocketAddress
                ? ((InetSocketAddress) session.getClientAddress()).getAddress().getHostAddress()
                : String.valueOf(session.getClientAddress());
        int clientPort = session.getClientAddress() instanceof InetSocketAddress
                ? ((InetSocketAddress) session.getClientAddress()).getPort()
                : -1;
        String banner = session.getClientVersion();

        dbLogger.logAuthAttempt("SSH", client, clientPort, username, password, banner);
    }

    private static class FakeShellCommand implements Command, CommandLifecycle {
        private final ExecutorService exec;
        private final DBLogger dbLogger;
        private final MalwareFetcher malwareFetcher;
        private final ServerSession session;
        private InputStream in;
        private OutputStream out;
        private ExitCallback cb;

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
                try (PrintWriter pw = new PrintWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8), true)) {
                    String clientIp = session.getClientAddress() instanceof InetSocketAddress
                            ? ((InetSocketAddress) session.getClientAddress()).getAddress().getHostAddress()
                            : String.valueOf(session.getClientAddress());
                    int clientPort = session.getClientAddress() instanceof InetSocketAddress
                            ? ((InetSocketAddress) session.getClientAddress()).getPort()
                            : -1;
                            
                    ShellContext shellCtx = new ShellContext(clientIp, clientPort);
                    CommandDispatcher dispatcher = new CommandDispatcher(dbLogger, malwareFetcher, "SSH");
                    
                    pw.print("Welcome to Ubuntu 20.04.4 LTS (Focal Fossa)\r\n");
                    pw.print("Last login: " + ZonedDateTime.now().minusMinutes(3) + "\r\n");
                    pw.print(getPrompt(shellCtx));
                    pw.flush();
                    StringBuilder sb = new StringBuilder();
                    List<String> history = new java.util.ArrayList<>();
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
                                if (cmdLine.equals("history")) {
                                    dbLogger.logSshCommand("SSH", shellCtx.getClientIp(), shellCtx.getClientPort(), cmdLine);
                                    for (int i = 0; i < history.size(); i++) {
                                        pw.print(String.format(" %4d  %s\r\n", i + 1, history.get(i)));
                                    }
                                } else {
                                    pw.print(dispatcher.execute(cmdLine, shellCtx));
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
                    if (cb != null) cb.onExit(0);
                }
            });
        }
        @Override public void destroy(ChannelSession ch) { }
        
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

            java.util.List<String> candidates = new java.util.ArrayList<>();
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
                    if (java.nio.file.Files.isDirectory(targetDir)) {
                        try (java.util.stream.Stream<java.nio.file.Path> stream = java.nio.file.Files.list(targetDir)) {
                            for (java.nio.file.Path p : stream.collect(java.util.stream.Collectors.toList())) {
                                String name = p.getFileName().toString();
                                if (name.startsWith(prefix)) {
                                    if (java.nio.file.Files.isDirectory(p)) name += "/";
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
                    String clientIp = session.getClientAddress() instanceof InetSocketAddress
                            ? ((InetSocketAddress) session.getClientAddress()).getAddress().getHostAddress()
                            : String.valueOf(session.getClientAddress());
                    int clientPort = session.getClientAddress() instanceof InetSocketAddress
                            ? ((InetSocketAddress) session.getClientAddress()).getPort()
                            : -1;
                    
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



    public void stop() {
        try {
            executor.shutdownNow();
        } catch (Exception ignored) { }
    }

    public static void main(String[] a) throws Exception {
        String jdbc = System.getenv().getOrDefault("HONEY_JDBC", "jdbc:postgresql://127.0.0.1:5432/honey");
        String user = System.getenv().getOrDefault("HONEY_DB_USER", "honey");
        String pass = System.getenv().getOrDefault("HONEY_DB_PASS", "honey");
        int port = Integer.parseInt(System.getenv().getOrDefault("SSH_PORT", "2222"));
        DBLogger dbLogger = new DBLogger(jdbc, user, pass);
        MalwareFetcher mf = new MalwareFetcher(dbLogger);
        SSHHoney s = new SSHHoney(dbLogger, mf);
        s.start(port);
        Thread.currentThread().join();
    }
}
