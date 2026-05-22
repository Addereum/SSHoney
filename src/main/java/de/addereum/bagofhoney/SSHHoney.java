package de.addereum.bagofhoney;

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
                    pw.print("Welcome to Ubuntu 20.04.4 LTS (Focal Fossa)\r\n");
                    pw.print("Last login: " + ZonedDateTime.now().minusMinutes(3) + "\r\n");
                    pw.print("root@k8s-worker-5:~# ");
                    pw.flush();
                    StringBuilder sb = new StringBuilder();
                    List<String> history = new java.util.ArrayList<>();
                    int historyIndex = 0;
                    int c;
                    while ((c = in.read()) != -1) {
                        if (c == 27) { 
                            int next1 = in.read();
                            if (next1 == '[') {
                                int next2 = in.read();
                                if (next2 == 'A') { 
                                    if (historyIndex > 0) {
                                        historyIndex--;
                                        String histCmd = history.get(historyIndex);
                                        pw.print("\033[2K\rroot@k8s-worker-5:~# " + histCmd);
                                        pw.flush();
                                        sb.setLength(0);
                                        sb.append(histCmd);
                                    }
                                } else if (next2 == 'B') { 
                                    if (historyIndex < history.size() - 1) {
                                        historyIndex++;
                                        String histCmd = history.get(historyIndex);
                                        pw.print("\033[2K\rroot@k8s-worker-5:~# " + histCmd);
                                        pw.flush();
                                        sb.setLength(0);
                                        sb.append(histCmd);
                                    } else if (historyIndex == history.size() - 1 || historyIndex == history.size()) {
                                        historyIndex = history.size();
                                        pw.print("\033[2K\rroot@k8s-worker-5:~# ");
                                        pw.flush();
                                        sb.setLength(0);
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

                            if (!line.trim().isEmpty()) {
                                history.add(line);
                                historyIndex = history.size();
                            }

                            String client = session.getClientAddress() instanceof InetSocketAddress
                                    ? ((InetSocketAddress) session.getClientAddress()).getAddress().getHostAddress()
                                    : String.valueOf(session.getClientAddress());
                            int clientPort = session.getClientAddress() instanceof InetSocketAddress
                                    ? ((InetSocketAddress) session.getClientAddress()).getPort()
                                    : -1;
                            
                            String cmdLine = line.trim();
                            if (!cmdLine.isEmpty()) {
                                dbLogger.logSshCommand("SSH", client, clientPort, cmdLine);
                                
                                if (cmdLine.startsWith("wget ") || cmdLine.startsWith("curl ")) {
                                    String url = extractUrl(cmdLine);
                                    if (url != null) {
                                        malwareFetcher.fetchAsync(url, client);
                                    }
                                }
                            }

                            if (cmdLine.equalsIgnoreCase("exit") || cmdLine.equalsIgnoreCase("logout")) {
                                pw.print("logout\r\n");
                                break;
                            }

                            if (cmdLine.equals("history")) {
                                for (int i = 0; i < history.size(); i++) {
                                    pw.print(String.format(" %4d  %s\r\n", i + 1, history.get(i)));
                                }
                            } else {
                                writeFakeResponse(pw, cmdLine);
                            }

                            pw.print("root@k8s-worker-5:~# ");
                            pw.flush();
                        } else if (c == 127 || c == '\b') {
                            if (sb.length() > 0) {
                                sb.setLength(sb.length() - 1);
                                pw.print("\b \b");
                                pw.flush();
                            }
                        } else if (c == 3) {
                            pw.print("^C\r\nroot@k8s-worker-5:~# ");
                            pw.flush();
                            sb.setLength(0);
                            historyIndex = history.size();
                        } else if (c == 4) {
                            pw.print("logout\r\n");
                            break;
                        } else if (c >= 32 && c <= 126) {
                            sb.append((char) c);
                            pw.print((char) c);
                            pw.flush();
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
                    String client = session.getClientAddress() instanceof InetSocketAddress
                            ? ((InetSocketAddress) session.getClientAddress()).getAddress().getHostAddress()
                            : String.valueOf(session.getClientAddress());
                    int clientPort = session.getClientAddress() instanceof InetSocketAddress
                            ? ((InetSocketAddress) session.getClientAddress()).getPort()
                            : -1;
                    
                    dbLogger.logSshCommand("SSH", client, clientPort, cmd);
                    
                    if (cmd.startsWith("wget ") || cmd.startsWith("curl ")) {
                        String url = extractUrl(cmd);
                        if (url != null) {
                            malwareFetcher.fetchAsync(url, client);
                        }
                    }
                    
                    writeFakeResponse(pw, cmd);
                } catch (Exception ignored) { }
                finally { if (cb != null) cb.onExit(127); }
            });
        }
        @Override public void destroy(ChannelSession ch) { }
    }

    private static String extractUrl(String cmd) {
        String[] parts = cmd.split("\\s+");
        for (String p : parts) {
            if (p.startsWith("http://") || p.startsWith("https://")) {
                return p.replace("'", "").replace("\"", "");
            }
        }
        return null;
    }

    private static void writeFakeResponse(PrintWriter pw, String line) {
        String tLine = line.trim();
        if (tLine.isEmpty()) return;
        if (tLine.equals("whoami")) pw.print("root\r\n");
        else if (tLine.equals("id")) pw.print("uid=0(root) gid=0(root) groups=0(root)\r\n");
        else if (tLine.equals("pwd")) pw.print("/root\r\n");
        else if (tLine.equals("uname -a") || tLine.equals("uname")) pw.print("Linux k8s-worker-5 5.4.0-104-generic #118-Ubuntu SMP Wed Mar 2 19:02:41 UTC 2022 x86_64 x86_64 x86_64 GNU/Linux\r\n");
        else if (tLine.startsWith("ls")) pw.print("snap  scripts  README.txt\r\n");
        else if (tLine.startsWith("echo ")) pw.print(tLine.substring(5) + "\r\n");
        else if (tLine.startsWith("wget ") || tLine.startsWith("curl ")) pw.print("Resolving host... connected.\r\nHTTP request sent, awaiting response... 200 OK\r\nSaving to: 'downloaded_file'\r\n100%[======================================>] 1,024  --.-K/s   in 0s\r\n");
        else pw.print("bash: " + tLine.split(" ")[0] + ": command not found\r\n");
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
