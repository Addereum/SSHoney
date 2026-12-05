package de.addereum.bagofhoney;

import de.addereum.bagofhoney.http.HttpHoney;
import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.security.ConnectionGuard;
import de.addereum.bagofhoney.security.LogSanitizer;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Command(
        name = "bagofhoney",
        mixinStandardHelpOptions = true,
        version = "bagofhoney 1.1",
        description = "Run SSH/Telnet/HTTP/TCP/UDP honeypot services"
)
public class App implements Runnable {
    private static final Logger log = LoggerFactory.getLogger(App.class);

    private static final ExecutorService exec = Executors.newFixedThreadPool(32, r -> {
        Thread t = new Thread(r, "Honey-TCP");
        t.setDaemon(true);
        return t;
    });

    @Option(names = {"--no-tcp"}, description = "Disable TCP honeypot")
    private boolean disableTcp;

    @Option(names = {"--no-udp"}, description = "Disable UDP honeypot")
    private boolean disableUdp;

    @Option(names = {"--no-http"}, description = "Disable HTTP honeypot")
    private boolean disableHttp;

    @Option(names = {"--ssh-port"}, description = "SSH honeypot port", defaultValue = "${env:SSH_PORT:-2222}")
    private int sshPort;

    @Option(names = {"--tcp-ports"}, description = "Comma-separated TCP ports", defaultValue = "${env:TCP_PORTS:-5000}")
    private String tcpPorts;

    @Option(names = {"--udp-ports"}, description = "Comma-separated UDP ports", defaultValue = "${env:UDP_PORTS:-4000}")
    private String udpPorts;

    @Option(names = {"--telnet-port"}, description = "Telnet honeypot port", defaultValue = "${env:TELNET_PORT:-2323}")
    private int telnetPort;

    @Option(names = {"--http-port"}, description = "HTTP honeypot port", defaultValue = "${env:HTTP_PORT:-8081}")
    private int httpPort;

    @Option(names = {"--metrics-port"}, description = "Prometheus metrics port (0 = off)", defaultValue = "${env:METRICS_PORT:-9100}")
    private int metricsPort;

    @Option(names = {"--no-redis"}, description = "Disable Redis honeypot")
    private boolean disableRedis;

    @Option(names = {"--no-ftp"}, description = "Disable FTP honeypot")
    private boolean disableFtp;

    @Option(names = {"--no-docker-api"}, description = "Disable Docker API honeypot")
    private boolean disableDockerApi;

    @Option(names = {"--no-rdp"}, description = "Disable RDP honeypot")
    private boolean disableRdp;

    @Option(names = {"--no-mysql"}, description = "Disable MySQL honeypot")
    private boolean disableMysql;

    @Option(names = {"--no-socks"}, description = "Disable SOCKS honeypot")
    private boolean disableSocks;

    @Option(names = {"--redis-port"}, description = "Redis honeypot port (0 = off)", defaultValue = "${env:REDIS_PORT:-6379}")
    private int redisPort;

    @Option(names = {"--ftp-port"}, description = "FTP honeypot port (0 = off)", defaultValue = "${env:FTP_PORT:-2121}")
    private int ftpPort;

    @Option(names = {"--docker-api-port"}, description = "Docker API honeypot port (0 = off)", defaultValue = "${env:DOCKER_API_PORT:-2375}")
    private int dockerApiPort;

    @Option(names = {"--rdp-port"}, description = "RDP honeypot port (0 = off)", defaultValue = "${env:RDP_PORT:-3389}")
    private int rdpPort;

    @Option(names = {"--mysql-port"}, description = "MySQL honeypot port (0 = off)", defaultValue = "${env:MYSQL_PORT:-3306}")
    private int mysqlPort;

    @Option(names = {"--socks-port"}, description = "SOCKS honeypot port (0 = off)", defaultValue = "${env:SOCKS_PORT:-1080}")
    private int socksPort;

    public static void main(String[] args) {
        int exitCode = new CommandLine(new App()).execute(args);
        System.exit(exitCode);
    }

    @Override
    public void run() {
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "info");

        DBLogger dbLogger = new DBLogger(
                System.getenv().getOrDefault("HONEY_JDBC", "jdbc:postgresql://db:5432/honey"),
                System.getenv().getOrDefault("HONEY_DB_USER", "honey"),
                System.getenv().getOrDefault("HONEY_DB_PASS", "honey")
        );

        MalwareFetcher malwareFetcher = new MalwareFetcher(dbLogger);
        SSHHoney.UploadCaptureAccessor.setDbLogger(dbLogger);

        ConnectionGuard guard = ConnectionGuard.fromEnv("HONEY_MAX_CONN_PER_IP", "HONEY_MAX_CONN_TOTAL", 3, 200);

        if (metricsPort > 0) {
            Metrics.start(metricsPort);
        }

        exec.submit(() -> runSSH(sshPort, dbLogger, malwareFetcher, guard));

        TelnetHoney telnet = new TelnetHoney(dbLogger, malwareFetcher, guard);
        telnet.start(telnetPort);

        if (!disableHttp) {
            exec.submit(() -> {
                try {
                    log.info("Starting HTTP honeypot on port {}", httpPort);
                    HttpHoney http = new HttpHoney(dbLogger, guard);
                    http.start(httpPort);
                } catch (Exception e) {
                    log.error("HTTP honeypot error", e);
                }
            });
        }

        if (!disableRedis && redisPort > 0) {
            exec.submit(() -> {
                try {
                    log.info("Starting Redis honeypot on port {}", redisPort);
                    new de.addereum.bagofhoney.redis.RedisHoney(dbLogger, guard).start(redisPort);
                } catch (Exception e) {
                    log.error("Redis honeypot error", e);
                }
            });
        }

        if (!disableFtp && ftpPort > 0) {
            exec.submit(() -> {
                try {
                    log.info("Starting FTP honeypot on port {}", ftpPort);
                    new de.addereum.bagofhoney.ftp.FtpHoney(dbLogger, guard).start(ftpPort);
                } catch (Exception e) {
                    log.error("FTP honeypot error", e);
                }
            });
        }

        if (!disableDockerApi && dockerApiPort > 0) {
            exec.submit(() -> {
                try {
                    log.info("Starting Docker API honeypot on port {}", dockerApiPort);
                    new de.addereum.bagofhoney.http.DockerApiHoney(dbLogger, guard).start(dockerApiPort);
                } catch (Exception e) {
                    log.error("Docker API honeypot error", e);
                }
            });
        }

        if (!disableRdp && rdpPort > 0) {
            exec.submit(() -> {
                try {
                    log.info("Starting RDP honeypot on port {}", rdpPort);
                    new de.addereum.bagofhoney.rdp.RdpHoney(dbLogger, guard).start(rdpPort);
                } catch (Exception e) {
                    log.error("RDP honeypot error", e);
                }
            });
        }

        if (!disableMysql && mysqlPort > 0) {
            exec.submit(() -> {
                try {
                    log.info("Starting MySQL honeypot on port {}", mysqlPort);
                    new de.addereum.bagofhoney.mysql.MysqlHoney(dbLogger, guard).start(mysqlPort);
                } catch (Exception e) {
                    log.error("MySQL honeypot error", e);
                }
            });
        }

        if (!disableSocks && socksPort > 0) {
            exec.submit(() -> {
                try {
                    log.info("Starting SOCKS honeypot on port {}", socksPort);
                    new de.addereum.bagofhoney.socks.SocksHoney(dbLogger, guard).start(socksPort);
                } catch (Exception e) {
                    log.error("SOCKS honeypot error", e);
                }
            });
        }

        if (!disableUdp) {
            String[] ports = udpPorts.split(",");
            for (String portStr : ports) {
                try {
                    int port = Integer.parseInt(portStr.trim());
                    exec.submit(() -> runUDP(port, dbLogger));
                } catch (NumberFormatException e) {
                    log.error("Invalid UDP port: {}", LogSanitizer.clean(portStr));
                }
            }
        }

        if (!disableTcp) {
            String[] ports = tcpPorts.split(",");
            for (String portStr : ports) {
                try {
                    int port = Integer.parseInt(portStr.trim());
                    exec.submit(() -> runTCP(port, dbLogger, guard));
                } catch (NumberFormatException e) {
                    log.error("Invalid TCP port: {}", LogSanitizer.clean(portStr));
                }
            }
        }

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            Metrics.stop();
            dbLogger.close();
        }));

        try {
            Thread.currentThread().join();
        } catch (InterruptedException ignored) {}
    }

    private static void runSSH(int sshPort, DBLogger dbLogger, MalwareFetcher malwareFetcher, ConnectionGuard guard) {
        try {
            SSHHoney ssh = new SSHHoney(dbLogger, malwareFetcher, guard);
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
                Metrics.inc("bagofhoney_udp_connections_total");

                byte[] reply = ("OK " + System.currentTimeMillis()).getBytes(StandardCharsets.UTF_8);
                ds.send(new DatagramPacket(reply, reply.length, p.getAddress(), p.getPort()));
            }
        } catch (Exception e) {
            log.error("UDP listener error", e);
        }
    }

    private static void runTCP(int tcpPort, DBLogger dbLogger, ConnectionGuard guard) {
        try (ServerSocket ss = new ServerSocket(tcpPort, 128)) {
            log.info("TCP honeypot listening on {}", tcpPort);
            while (true) {
                Socket s = ss.accept();
                exec.submit(() -> handleTCP(s, dbLogger, guard));
            }
        } catch (Exception e) {
            log.error("TCP listener error", e);
        }
    }

    private static void handleTCP(Socket s, DBLogger dbLogger, ConnectionGuard guard) {
        String ip = s.getInetAddress().getHostAddress();
        if (!guard.tryAcquire(ip)) {
            Metrics.inc("bagofhoney_ratelimit_rejections_total");
            try { s.close(); } catch (Exception ignored) {}
            return;
        }
        try (s) {
            Metrics.inc("bagofhoney_tcp_connections_total");
            s.setSoTimeout(2000);
            int port = s.getPort();
            byte[] buf = new byte[4096];
            int read = s.getInputStream().read(buf);

            if (read > 0) {
                byte[] payload = new byte[read];
                System.arraycopy(buf, 0, payload, 0, read);
                dbLogger.logTcpPayload(ip, port, s.getLocalPort(), payload);
            }

            s.getOutputStream().write("HELLO\n".getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            log.debug("TCP connection error: {}", e.toString());
        } finally {
            guard.release(ip);
        }
    }
}
