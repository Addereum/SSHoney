package de.addereum.bagofhoney;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.net.*;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.util.concurrent.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Command(
        name = "bagofhoney",
        mixinStandardHelpOptions = true,
        version = "bagofhoney 1.0",
        description = "Run SSH/TCP/UDP honeypot services"
)
public class App implements Runnable {
    private static final Logger log = LoggerFactory.getLogger(App.class);
    private static final ExecutorService exec = Executors.newCachedThreadPool();

    @Option(names = {"--no-tcp"}, description = "Disable TCP honeypot")
    private boolean disableTcp;

    @Option(names = {"--no-udp"}, description = "Disable UDP honeypot")
    private boolean disableUdp;

    @Option(names = {"--ssh-port"}, description = "SSH honeypot port", defaultValue = "${env:SSH_PORT:-2222}")
    private int sshPort;

    @Option(names = {"--tcp-ports"}, description = "Comma-separated TCP ports", defaultValue = "${env:TCP_PORTS:-5000}")
    private String tcpPorts;

    @Option(names = {"--udp-ports"}, description = "Comma-separated UDP ports", defaultValue = "${env:UDP_PORTS:-4000}")
    private String udpPorts;
    
    @Option(names = {"--telnet-port"}, description = "Telnet honeypot port", defaultValue = "${env:TELNET_PORT:-2323}")
    private int telnetPort;

    public static void main(String[] args) {
        int exitCode = new CommandLine(new App()).execute(args);
        System.exit(exitCode);
    }

    @Override
    public void run() {
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "debug");

        DBLogger dbLogger = new DBLogger(
                System.getenv().getOrDefault("HONEY_JDBC", "jdbc:postgresql://db:5432/honey"),
                System.getenv().getOrDefault("HONEY_DB_USER", "honey"),
                System.getenv().getOrDefault("HONEY_DB_PASS", "honey")
        );
        
        MalwareFetcher malwareFetcher = new MalwareFetcher(dbLogger);

        exec.submit(() -> runSSH(sshPort, dbLogger, malwareFetcher));
        
        TelnetHoney telnet = new TelnetHoney(dbLogger, malwareFetcher);
        telnet.start(telnetPort);

        if (!disableUdp) {
            String[] ports = udpPorts.split(",");
            for (String portStr : ports) {
                try {
                    int port = Integer.parseInt(portStr.trim());
                    exec.submit(() -> runUDP(port, dbLogger));
                } catch (NumberFormatException e) {
                    log.error("Invalid UDP port: {}", portStr);
                }
            }
        }

        if (!disableTcp) {
            String[] ports = tcpPorts.split(",");
            for (String portStr : ports) {
                try {
                    int port = Integer.parseInt(portStr.trim());
                    exec.submit(() -> runTCP(port, dbLogger));
                } catch (NumberFormatException e) {
                    log.error("Invalid TCP port: {}", portStr);
                }
            }
        }

        try {
            Thread.currentThread().join();
        } catch (InterruptedException ignored) {}
    }

    private static void runSSH(int sshPort, DBLogger dbLogger, MalwareFetcher malwareFetcher) {
        try {
            SSHHoney ssh = new SSHHoney(dbLogger, malwareFetcher);
            log.info("Starting SSH honeypot on port {}", sshPort);
            ssh.start(sshPort);
        } catch (Exception e) {
            log.error("SSH honeypot error", e);
        }
    }

    private static void runUDP(int udpPort, DBLogger dbLogger) {
        try (DatagramSocket ds = new DatagramSocket(udpPort)) {
            log.info("UDP honeypot listening on {}", udpPort);
            byte[] buf = new byte[4096];
            while (true) {
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                ds.receive(p);
                
                byte[] payload = new byte[p.getLength()];
                System.arraycopy(p.getData(), 0, payload, 0, p.getLength());
                dbLogger.logUdpPayload(p.getAddress().getHostAddress(), p.getPort(), udpPort, payload);
                
                byte[] reply = ("OK " + System.currentTimeMillis()).getBytes(StandardCharsets.UTF_8);
                ds.send(new DatagramPacket(reply, reply.length, p.getAddress(), p.getPort()));
            }
        } catch (Exception e) {
            log.error("UDP listener error", e);
        }
    }

    private static void runTCP(int tcpPort, DBLogger dbLogger) {
        try (ServerSocket ss = new ServerSocket(tcpPort)) {
            log.info("TCP honeypot listening on {}", tcpPort);
            while (true) {
                Socket s = ss.accept();
                exec.submit(() -> handleTCP(s, dbLogger));
            }
        } catch (Exception e) {
            log.error("TCP listener error", e);
        }
    }

    private static void handleTCP(Socket s, DBLogger dbLogger) {
        try (s) {
            s.setSoTimeout(2000);
            InetAddress addr = s.getInetAddress();
            int port = s.getPort();
            byte[] buf = new byte[4096];
            int read = s.getInputStream().read(buf);
            
            if (read > 0) {
                byte[] payload = new byte[read];
                System.arraycopy(buf, 0, payload, 0, read);
                dbLogger.logTcpPayload(addr.getHostAddress(), port, s.getLocalPort(), payload);
            }
            
            s.getOutputStream().write("HELLO\n".getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            log.debug("TCP connection error: {}", e.toString());
        }
    }

    private static String truncate(String in, int maxLen) {
        if (in == null) return "";
        return in.length() > maxLen ? in.substring(0, maxLen) + "..." : in;
    }
}