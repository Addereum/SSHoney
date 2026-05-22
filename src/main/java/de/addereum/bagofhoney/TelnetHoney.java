package de.addereum.bagofhoney;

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
    private final DBLogger dbLogger;
    private final MalwareFetcher malwareFetcher;
    private final ExecutorService executor;
    private volatile boolean running = true;
    private ServerSocket serverSocket;

    public TelnetHoney(DBLogger dbLogger, MalwareFetcher malwareFetcher) {
        this.dbLogger = dbLogger;
        this.malwareFetcher = malwareFetcher;
        this.executor = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "Telnet-Handler");
            t.setDaemon(true);
            return t;
        });
    }

    public void start(int port) {
        executor.submit(() -> {
            try {
                serverSocket = new ServerSocket(port);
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
        
        try (s;
             InputStream in = s.getInputStream();
             OutputStream out = s.getOutputStream();
             BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
             PrintWriter writer = new PrintWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8), true)) {
            
            s.setSoTimeout(60000); // 1 minute timeout
            
            writer.print("Ubuntu 20.04 LTS\r\n\r\nUsername: ");
            writer.flush();
            
            String username = reader.readLine();
            if (username == null) return;
            
            writer.print("Password: ");
            writer.flush();
            
            String password = reader.readLine();
            if (password == null) return;
            
            dbLogger.logAuthAttempt("TELNET", clientIp, clientPort, username.trim(), password.trim(), "Telnet-Client");
            
            writer.print("\r\nWelcome to Ubuntu 20.04.4 LTS (Focal Fossa)\r\n");
            writer.print("Last login: Wed Mar  2 19:02:41 2022 from 192.168.1.100\r\n");
            
            while (running) {
                writer.print("root@k8s-worker-5:~# ");
                writer.flush();
                
                String line = reader.readLine();
                if (line == null) break;
                
                String cmd = line.trim();
                if (cmd.isEmpty()) continue;
                
                dbLogger.logSshCommand("TELNET", clientIp, clientPort, cmd);
                
                if (cmd.equalsIgnoreCase("exit") || cmd.equalsIgnoreCase("logout") || cmd.equalsIgnoreCase("quit")) {
                    writer.print("logout\r\n");
                    break;
                }
                
                if (cmd.startsWith("wget ") || cmd.startsWith("curl ")) {
                    String url = extractUrl(cmd);
                    if (url != null) {
                        malwareFetcher.fetchAsync(url, clientIp);
                    }
                }
                
                writeFakeResponse(writer, cmd);
            }
            
        } catch (Exception e) {
            log.debug("Telnet client error {}: {}", clientIp, e.getMessage());
        }
    }

    private String extractUrl(String cmd) {
        String[] parts = cmd.split("\\s+");
        for (String p : parts) {
            if (p.startsWith("http://") || p.startsWith("https://")) {
                return p.replace("'", "").replace("\"", "");
            }
        }
        return null;
    }

    private void writeFakeResponse(PrintWriter pw, String line) {
        String tLine = line.trim();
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
        running = false;
        try {
            if (serverSocket != null) serverSocket.close();
        } catch (Exception ignored) {}
        executor.shutdownNow();
    }
}
