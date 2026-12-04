package de.addereum.bagofhoney.shell;

import de.addereum.bagofhoney.DBLogger;
import de.addereum.bagofhoney.MalwareFetcher;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public class CommandDispatcher {
    private final DBLogger dbLogger;
    private final MalwareFetcher malwareFetcher;
    private final String protocol;
    private volatile long sessionId = 0;

    public CommandDispatcher(DBLogger dbLogger, MalwareFetcher malwareFetcher, String protocol) {
        this.dbLogger = dbLogger;
        this.malwareFetcher = malwareFetcher;
        this.protocol = protocol;
    }

    /** Correlates all logged commands with one interactive session. */
    public void setSessionId(long id) {
        this.sessionId = id;
    }

    public String execute(String inputLine, ShellContext ctx) {
        String line = inputLine.trim();
        if (line.isEmpty()) return "";

        // Log the command to the database
        if (dbLogger != null) {
            dbLogger.logSshCommand(protocol, ctx.getClientIp(), ctx.getClientPort(), line, sessionId);
        }

        // Fetch malware for wget/curl
        if (malwareFetcher != null && (line.startsWith("wget ") || line.startsWith("curl "))) {
            String url = extractUrl(line);
            if (url != null) {
                malwareFetcher.fetchAsync(url, ctx.getClientIp());
            }
        }

        // Expand environment variables (e.g., $USER)
        line = expandVariables(line, ctx.getEnvVars());

        // Split by pipe to handle basic grep
        String[] pipeParts = line.split("\\s*\\|\\s*", 2);
        String mainCmdLine = pipeParts[0];
        String grepLine = pipeParts.length > 1 && pipeParts[1].startsWith("grep ") ? pipeParts[1] : null;

        String[] args = mainCmdLine.split("\\s+");
        String cmd = args[0];

        String output;
        try {
            switch (cmd) {
                case "cd": output = cmdCd(args, ctx); break;
                case "ls": output = cmdLs(args, ctx); break;
                case "cat": output = cmdCat(args, ctx); break;
                case "pwd": output = ctx.getCurrentDir().toString() + "\r\n"; break;
                case "whoami": output = "root\r\n"; break;
                case "id": output = "uid=0(root) gid=0(root) groups=0(root)\r\n"; break;
                case "uname": output = handleUname(args); break;
                case "echo": output = handleEcho(args); break;
                case "export": output = cmdExport(args, ctx); break;
                case "env": output = cmdEnv(ctx); break;
                case "mkdir": output = cmdMkdir(args, ctx); break;
                case "touch": output = cmdTouch(args, ctx); break;
                case "rm": output = cmdRm(args, ctx); break;
                case "nvidia-smi": output = handleNvidiaSmi(); break;
                case "docker": output = handleDocker(args); break;
                case "kubectl": output = handleKubectl(args); break;
                case "ps": output = handlePs(args); break;
                case "wget":
                case "curl": output = handleDownload(args); break;
                default: output = "bash: " + cmd + ": command not found\r\n"; break;
            }
            
            if (grepLine != null && !output.isEmpty()) {
                output = handleGrep(output, grepLine);
            }
            
            return output;
        } catch (Exception e) {
            return "bash: " + cmd + ": error executing command\r\n";
        }
    }

    private String expandVariables(String input, Map<String, String> env) {
        Matcher m = Pattern.compile("\\$(\\w+)").matcher(input);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String var = m.group(1);
            String val = env.getOrDefault(var, "");
            m.appendReplacement(sb, Matcher.quoteReplacement(val));
        }
        m.appendTail(sb);
        return sb.toString();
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

    private String cmdCd(String[] args, ShellContext ctx) {
        if (args.length < 2) {
            ctx.setCurrentDir(ctx.getVfs().getPath("/root"));
            return "";
        }
        Path target = ctx.resolvePath(args[1]);
        if (Files.isDirectory(target)) {
            ctx.setCurrentDir(target);
            ctx.getEnvVars().put("PWD", target.toString());
            return "";
        }
        return "bash: cd: " + args[1] + ": No such file or directory\r\n";
    }

    private String cmdLs(String[] args, ShellContext ctx) throws IOException {
        Path target = ctx.getCurrentDir();
        boolean showAll = false;
        boolean longFormat = false;

        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("-")) {
                if (args[i].contains("a")) showAll = true;
                if (args[i].contains("l")) longFormat = true;
            } else {
                target = ctx.resolvePath(args[i]);
            }
        }

        if (!Files.exists(target)) return "ls: cannot access '" + target + "': No such file or directory\r\n";
        if (!Files.isDirectory(target)) return target.getFileName() + "\r\n";

        StringBuilder sb = new StringBuilder();
        try (Stream<Path> stream = Files.list(target)) {
            List<Path> files = stream.collect(Collectors.toList());
            if (showAll) {
                files.add(0, target.resolve("."));
                files.add(1, target.resolve(".."));
            }

            for (Path p : files) {
                String name = p.getFileName() != null ? p.getFileName().toString() : "/";
                if (!showAll && name.startsWith(".")) continue;

                if (longFormat) {
                    String perms = Files.isDirectory(p) ? "drwxr-xr-x" : "-rw-r--r--";
                    long size = Files.isDirectory(p) ? 4096 : (Files.exists(p) ? Files.size(p) : 0);
                    sb.append(String.format("%s 1 root root %5d Mar  2  2022 %s\r\n", perms, size, name));
                } else {
                    sb.append(name).append("  ");
                }
            }
        }
        if (!longFormat && sb.length() > 0) sb.append("\r\n");
        return sb.toString();
    }

    private String cmdCat(String[] args, ShellContext ctx) throws IOException {
        if (args.length < 2) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("-")) continue; // ignore flags
            Path target = ctx.resolvePath(args[i]);
            if (!Files.exists(target)) {
                sb.append("cat: ").append(args[i]).append(": No such file or directory\r\n");
            } else if (Files.isDirectory(target)) {
                sb.append("cat: ").append(args[i]).append(": Is a directory\r\n");
            } else {
                String content = Files.readString(target);
                content = content.replace("\r\n", "\n").replace("\n", "\r\n");
                sb.append(content);
                if (!content.endsWith("\r\n")) sb.append("\r\n");
            }
        }
        return sb.toString();
    }

    private String cmdMkdir(String[] args, ShellContext ctx) throws IOException {
        if (args.length < 2) return "mkdir: missing operand\r\n";
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("-")) continue;
            Path target = ctx.resolvePath(args[i]);
            Files.createDirectories(target);
        }
        return "";
    }

    private String cmdTouch(String[] args, ShellContext ctx) throws IOException {
        if (args.length < 2) return "touch: missing file operand\r\n";
        for (int i = 1; i < args.length; i++) {
            Path target = ctx.resolvePath(args[i]);
            if (!Files.exists(target)) {
                Files.createFile(target);
            }
        }
        return "";
    }

    private String cmdRm(String[] args, ShellContext ctx) throws IOException {
        if (args.length < 2) return "rm: missing operand\r\n";
        boolean recursive = Arrays.asList(args).contains("-r") || Arrays.asList(args).contains("-rf");
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("-")) continue;
            Path target = ctx.resolvePath(args[i]);
            if (!Files.exists(target)) {
                if (!Arrays.asList(args).contains("-f")) {
                    return "rm: cannot remove '" + args[i] + "': No such file or directory\r\n";
                }
                continue;
            }
            if (Files.isDirectory(target) && !recursive) {
                return "rm: cannot remove '" + args[i] + "': Is a directory\r\n";
            }
            deleteRecursively(target);
        }
        return "";
    }

    private void deleteRecursively(Path p) throws IOException {
        if (Files.isDirectory(p)) {
            try (Stream<Path> s = Files.list(p)) {
                for (Path child : s.collect(Collectors.toList())) deleteRecursively(child);
            }
        }
        Files.delete(p);
    }

    private String cmdExport(String[] args, ShellContext ctx) {
        if (args.length < 2) return cmdEnv(ctx);
        for (int i = 1; i < args.length; i++) {
            String[] parts = args[i].split("=", 2);
            if (parts.length == 2) {
                ctx.getEnvVars().put(parts[0], parts[1]);
            }
        }
        return "";
    }

    private String cmdEnv(ShellContext ctx) {
        StringBuilder sb = new StringBuilder();
        ctx.getEnvVars().forEach((k, v) -> sb.append(k).append("=").append(v).append("\r\n"));
        return sb.toString();
    }

    private String handleEcho(String[] args) {
        if (args.length < 2) return "\r\n";
        return String.join(" ", Arrays.copyOfRange(args, 1, args.length)).replace("\"", "") + "\r\n";
    }

    private String handleUname(String[] args) {
        if (Arrays.asList(args).contains("-a")) {
            return "Linux k8s-worker-5 5.4.0-104-generic #118-Ubuntu SMP Wed Mar 2 19:02:41 UTC 2022 x86_64 x86_64 x86_64 GNU/Linux\r\n";
        }
        return "Linux\r\n";
    }

    private String handleDownload(String[] args) {
        return "Resolving host... connected.\r\nHTTP request sent, awaiting response... 200 OK\r\nSaving to: 'downloaded_file'\r\n100%[======================================>] 1,024  --.-K/s   in 0s\r\n";
    }

    private String handleNvidiaSmi() {
        return "+-----------------------------------------------------------------------------+\r\n" +
               "| NVIDIA-SMI 470.199.02   Driver Version: 470.199.02   CUDA Version: 11.4     |\r\n" +
               "|-------------------------------+----------------------+----------------------+\r\n" +
               "| GPU  Name        Persistence-M| Bus-Id        Disp.A | Volatile Uncorr. ECC |\r\n" +
               "| Fan  Temp  Perf  Pwr:Usage/Cap|         Memory-Usage | GPU-Util  Compute M. |\r\n" +
               "|                               |                      |               MIG M. |\r\n" +
               "|===============================+======================+======================|\r\n" +
               "|   0  Tesla T4            On   | 00000000:00:04.0 Off |                    0 |\r\n" +
               "| N/A   43C    P0    28W /  70W |    819MiB / 15109MiB |      4%      Default |\r\n" +
               "|                               |                      |                  N/A |\r\n" +
               "+-------------------------------+----------------------+----------------------+\r\n";
    }

    private String handleDocker(String[] args) {
        if (args.length > 1 && args[1].equals("ps")) {
            return "CONTAINER ID   IMAGE                 COMMAND                  CREATED      STATUS      PORTS                                       NAMES\r\n" +
                   "a1b2c3d4e5f6   redis:alpine          \"docker-entrypoint.s…\"   2 days ago   Up 2 days   0.0.0.0:6379->6379/tcp, :::6379->6379/tcp   redis-cache\r\n" +
                   "b2c3d4e5f6a1   nginx:latest          \"/docker-entrypoint.…\"   5 days ago   Up 5 days   0.0.0.0:80->80/tcp, :::80->80/tcp           nginx-proxy\r\n" +
                   "c3d4e5f6a1b2   bitcoin/bitcoin:0.21  \"bitcoind -printtoco…\"   1 week ago   Up 1 week   0.0.0.0:8333->8333/tcp                      bitcoin-node\r\n" +
                   "d4e5f6a1b2c3   mysql:5.7             \"docker-entrypoint.s…\"   2 weeks ago  Up 2 weeks  0.0.0.0:3306->3306/tcp, :::3306->3306/tcp   mysql-db\r\n";
        }
        return "Usage:  docker [OPTIONS] COMMAND\r\n\r\nA self-sufficient runtime for containers\r\n";
    }

    private String handleKubectl(String[] args) {
        if (args.length > 1 && args[1].equals("get") && args.length > 2 && args[2].equals("pods")) {
            return "NAMESPACE     NAME                               READY   STATUS    RESTARTS   AGE\r\n" +
                   "kube-system   coredns-74ff55c5b-xyz12            1/1     Running   0          42d\r\n" +
                   "kube-system   coredns-74ff55c5b-abc34            1/1     Running   0          42d\r\n" +
                   "kube-system   etcd-k8s-master                    1/1     Running   0          42d\r\n" +
                   "kube-system   kube-apiserver-k8s-master          1/1     Running   0          42d\r\n" +
                   "kube-system   kube-controller-manager-k8s-master 1/1     Running   1          42d\r\n" +
                   "kube-system   kube-proxy-abcde                   1/1     Running   0          42d\r\n" +
                   "kube-system   kube-scheduler-k8s-master          1/1     Running   0          42d\r\n" +
                   "default       nginx-deployment-75b59d57f4-x89p2  1/1     Running   0          12d\r\n" +
                   "default       redis-master-5d8b66464f-qwerty     1/1     Running   0          12d\r\n" +
                   "default       ml-training-job-gpu-01             1/1     Running   0          5h\r\n";
        }
        return "kubectl controls the Kubernetes cluster manager.\r\n";
    }

    private String handlePs(String[] args) {
        return "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\r\n" +
               "root           1  0.0  0.1 100980 11468 ?        Ss   Mar02   0:05 /sbin/init\r\n" +
               "root           2  0.0  0.0      0     0 ?        S    Mar02   0:00 [kthreadd]\r\n" +
               "root          10  0.0  0.0      0     0 ?        I<   Mar02   0:00 [mm_percpu_wq]\r\n" +
               "root         104  0.0  0.0  45612  6132 ?        Ss   Mar02   0:01 /lib/systemd/systemd-journald\r\n" +
               "root         135  0.0  0.0  21704  3948 ?        Ss   Mar02   0:00 /lib/systemd/systemd-udevd\r\n" +
               "systemd+     450  0.0  0.0  24248  6500 ?        Ss   Mar02   0:00 /lib/systemd/systemd-resolved\r\n" +
               "root         489  0.0  0.0  16616  2152 ?        Ss   Mar02   0:00 /usr/sbin/cron -f\r\n" +
               "message+     490  0.0  0.0   7432  3860 ?        Ss   Mar02   0:01 /usr/bin/dbus-daemon --system --address=systemd:\r\n" +
               "root         496  0.0  0.1  20120 10240 ?        Ss   Mar02   0:00 /usr/bin/python3 /usr/bin/networkd-dispatcher\r\n" +
               "root         505  0.0  0.0 220028  4164 ?        Ssl  Mar02   0:02 /usr/sbin/rsyslogd -n\r\n" +
               "root         511  0.0  0.1  16744  8128 ?        Ss   Mar02   0:00 /lib/systemd/systemd-logind\r\n" +
               "root         542  0.0  0.0  12176  2248 ?        Ss   Mar02   0:00 /sbin/agetty -o -p -- \\u --noclear tty1 linux\r\n" +
               "root         689  0.0  0.0  15716  5992 ?        Ss   Mar02   0:01 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\r\n" +
               "root        1023  0.0  0.5 1381200 45812 ?       Ssl  Mar02   0:15 /usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock\r\n" +
               "root        1105  0.0  0.3 1251320 28912 ?       Ssl  Mar02   0:08 /usr/bin/kubelet --bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf\r\n" +
               "root        2401  5.2  3.1 3412952 254120 ?      Sl   09:12   0:23 /usr/bin/python3 /opt/ai-training/train_model_v2.py --gpu 0\r\n" +
               "root        2455  0.0  0.0   8360  3448 pts/0    Ss   09:15   0:00 -bash\r\n" +
               "root        2488  0.0  0.0  10616  3300 pts/0    R+   09:16   0:00 ps aux\r\n";
    }

    private String handleGrep(String output, String grepCmd) {
        String[] grepArgs = grepCmd.split("\\s+");
        if (grepArgs.length < 2) return output; // invalid grep
        
        String searchTerm = grepArgs[1].replace("\"", "").replace("'", "");
        boolean ignoreCase = Arrays.asList(grepArgs).contains("-i");
        
        if (ignoreCase) searchTerm = searchTerm.toLowerCase();

        StringBuilder res = new StringBuilder();
        String[] lines = output.split("\r\n|\n");
        for (String l : lines) {
            String checkLine = ignoreCase ? l.toLowerCase() : l;
            if (checkLine.contains(searchTerm)) {
                res.append(l).append("\r\n");
            }
        }
        return res.toString();
    }
}
