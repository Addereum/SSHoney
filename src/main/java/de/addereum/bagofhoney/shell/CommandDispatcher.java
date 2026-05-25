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

    public CommandDispatcher(DBLogger dbLogger, MalwareFetcher malwareFetcher, String protocol) {
        this.dbLogger = dbLogger;
        this.malwareFetcher = malwareFetcher;
        this.protocol = protocol;
    }

    public String execute(String inputLine, ShellContext ctx) {
        String line = inputLine.trim();
        if (line.isEmpty()) return "";

        // Log the command to the database
        dbLogger.logSshCommand(protocol, ctx.getClientIp(), ctx.getClientPort(), line);

        // Fetch malware for wget/curl
        if (line.startsWith("wget ") || line.startsWith("curl ")) {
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
