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

        // Compound commands: ">/var/run/.x&&cd /var/run;>/tmp/.x;/bin/busybox echo -e '\x4b...'"
        // Split into segments on top-level ; && || (outside quotes) and run them
        // sequentially, honoring short-circuit semantics like a real shell.
        StringBuilder result = new StringBuilder();
        boolean lastOk = true;
        for (Segment seg : splitCompound(line)) {
            if (seg.op.equals("&&") && !lastOk) continue;
            if (seg.op.equals("||") && lastOk) continue;
            RedirectInfo redir = extractRedirects(seg.text, ctx);
            if (redir.cleaned.isEmpty()) {
                // Pure redirect like ">/var/run/.x" succeeded if target was created
                lastOk = redir.ok;
                continue;
            }
            String out = executeSingle(redir.cleaned, ctx);
            lastOk = !out.contains("command not found")
                    && !out.contains("error executing command")
                    && !out.contains("No such file or directory");
            if (redir.stdoutTarget != null) {
                if (!writeRedirectTarget(redir.stdoutTarget, redir.append, out, ctx)) {
                    lastOk = false;
                }
            } else {
                result.append(out);
            }
        }
        return result.toString();
    }

    private String executeSingle(String inputLine, ShellContext ctx) {
        String line = inputLine.trim();
        if (line.isEmpty()) return "";

        // sudo: strip the prefix and run the inner command (root anyway)
        while (line.startsWith("sudo ")) {
            line = line.substring(5).trim();
        }

        // Fetch malware referenced by download tools. Real droppers hide the
        // download inside compound commands and wrappers, e.g.
        //   cd /dev/shm && nohup sh -c 'wget -q -O /dev/shm/hog http://.../h'
        // so scan the whole segment for URLs whenever wget/curl is mentioned
        // anywhere, instead of only matching lines that *start* with wget/curl.
        if (malwareFetcher != null && DL_CMD.matcher(line).find()) {
            for (String url : extractUrls(line)) {
                malwareFetcher.fetchAsync(url, ctx.getClientIp());
            }
        }

        // Expand environment variables (e.g., $USER)
        line = expandVariables(line, ctx.getEnvVars());

        // Split into pipe segments; later segments act as filters (grep, base64, ...)
        String[] pipeParts = line.split("\\s*\\|\\s*");
        String[] args = pipeParts[0].split("\\s+");
        String cmd = args[0];

        // busybox multi-call binary: "/bin/busybox echo -e '\x4b\x56...'" -> run the applet
        if (cmd.equals("busybox") || cmd.endsWith("/busybox")) {
            if (args.length < 2) {
                return "BusyBox v1.31.1 () multi-call binary.\r\n"
                     + "Usage: busybox [function [arguments]...]\r\n";
            }
            args = Arrays.copyOfRange(args, 1, args.length);
            cmd = args[0];
        } else if (cmd.contains("/") && !cmd.equals("/bin/sh") && !cmd.equals("/bin/bash")) {
            // Absolute path to a known binary: /bin/echo, /usr/bin/id, /sbin/ifconfig ...
            String base = cmd.substring(cmd.lastIndexOf('/') + 1);
            if (!base.isEmpty()) {
                cmd = base;
            }
        }

        String output;
        try {
            switch (cmd) {
                case "cd": output = cmdCd(args, ctx); break;
                case "ls": output = cmdLs(args, ctx); break;
                case "cat": output = cmdCat(args, ctx); break;
                case "cp": output = cmdCp(args, ctx); break;
                case "mv": output = cmdMv(args, ctx); break;
                case "chmod":
                case "chown": output = cmdChmod(args, ctx); break;
                case "pwd": output = ctx.getCurrentDir().toString() + "\r\n"; break;
                case "whoami": output = "root\r\n"; break;
                case "sh":
                case "bash":
                case "ash":
                case "enable":
                case "system":
                case "shell":
                case "linuxshell":
                case "su":
                    // "subshell" / IoT router shell prompts: stay in fake shell silently
                    output = ""; break;
                case "id": output = "uid=0(root) gid=0(root) groups=0(root)\r\n"; break;
                case "hostname": output = "k8s-worker-5\r\n"; break;
                case "nproc": output = "8\r\n"; break;
                case "arch": output = "x86_64\r\n"; break;
                case "lscpu": output = handleLscpu(); break;
                case "dd": output = cmdDd(args, ctx); break;
                case "hexdump": output = cmdHexdump(args, ctx); break;
                case "uname": output = handleUname(args); break;
                case "echo": output = handleEcho(args); break;
                case "export": output = cmdExport(args, ctx); break;
                case "env": output = cmdEnv(ctx); break;
                case "mkdir": output = cmdMkdir(args, ctx); break;
                case "touch": output = cmdTouch(args, ctx); break;
                case "rm": output = cmdRm(args, ctx); break;
                case "grep": output = cmdGrepFile(args, ctx); break;
                case "head":
                case "tail": output = cmdHeadTail(args, ctx, cmd); break;
                case "wc": output = cmdWc(args, ctx); break;
                case "df": output = handleDf(args); break;
                case "free": output = handleFree(args); break;
                case "top":
                case "htop": output = handleTop(args); break;
                case "uptime": output = handleUptime(); break;
                case "date": output = handleDate(); break;
                case "ping": output = handlePing(args); break;
                case "ip":
                case "ifconfig": output = handleIp(args); break;
                case "netstat":
                case "ss": output = handleNetstat(args); break;
                case "apt":
                case "apt-get": output = handleApt(args); break;
                case "systemctl": output = handleSystemctl(args); break;
                case "service": output = handleService(args); break;
                case "crontab": output = handleCrontab(args); break;
                case "base64": output = handleBase64(args); break;
                case "md5sum":
                case "sha256sum": output = cmdHashSum(args, ctx, cmd); break;
                case "nvidia-smi": output = handleNvidiaSmi(); break;
                case "docker": output = handleDocker(args); break;
                case "kubectl": output = handleKubectl(args); break;
                case "ps": output = handlePs(args); break;
                case "wget":
                case "curl": output = handleDownload(cmd, args); break;
                default: output = "bash: " + cmd + ": command not found\r\n"; break;
            }

            // Apply pipe filters
            for (int i = 1; i < pipeParts.length; i++) {
                String filter = pipeParts[i].trim();
                if (filter.startsWith("grep")) {
                    output = handleGrep(output, filter);
                } else if (filter.startsWith("head")) {
                    output = handleHeadPipe(output, filter);
                } else if (filter.equals("more") || filter.equals("cat")) {
                    // pass-through
                } else if (filter.equals("base64")) {
                    output = java.util.Base64.getEncoder().encodeToString(output.getBytes(java.nio.charset.StandardCharsets.UTF_8)).replaceAll("(.{76})", "$1\r\n") + "\r\n";
                } else if (filter.equals("base64 -d") || filter.equals("base64 --decode")) {
                    output = new String(java.util.Base64.getMimeDecoder().decode(output.trim()), java.nio.charset.StandardCharsets.UTF_8);
                } else if (filter.equals("wc -l")) {
                    output = String.valueOf(output.split("\r\n|\n").length) + "\r\n";
                } else {
                    break; // unknown filter: keep output as-is
                }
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

    /** wget/curl/busybox-wget mentioned anywhere in the command. */
    private static final Pattern DL_CMD =
            Pattern.compile("(^|\\s|[\\'\"])(wget|curl|busybox)(\\s|[\\'\"]|$)");

    private static final Pattern URL_PATTERN =
            Pattern.compile("https?://[A-Za-z0-9._~:/?#@!$&()*+,;=%\\[\\]-]+");

    /** All URLs in the line, quotes and trailing punctuation stripped. */
    static List<String> extractUrls(String line) {
        List<String> urls = new ArrayList<>();
        if (line == null) return urls;
        Matcher m = URL_PATTERN.matcher(line);
        while (m.find()) {
            String u = m.group().replaceAll("['\")\\\\.,;]+$", "");
            if (!u.isEmpty() && !urls.contains(u)) urls.add(u);
        }
        return urls;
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
                byte[] raw = Files.readAllBytes(target);
                boolean binary = false;
                for (byte b : raw) {
                    if (b == 0) { binary = true; break; }
                }
                if (binary) {
                    sb.append(new String(raw, java.nio.charset.StandardCharsets.ISO_8859_1));
                } else {
                    String content = new String(raw, java.nio.charset.StandardCharsets.UTF_8);
                    content = content.replace("\r\n", "\n").replace("\n", "\r\n");
                    sb.append(content);
                    if (!content.endsWith("\r\n")) sb.append("\r\n");
                }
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
        boolean escape = false;
        boolean newline = true;
        int start = 1;
        while (start < args.length && args[start].matches("^-[neE]+$")) {
            if (args[start].contains("e")) escape = true;
            if (args[start].contains("n")) newline = false;
            start++;
        }
        if (start >= args.length) return newline ? "\r\n" : "";
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < args.length; i++) {
            if (i > start) sb.append(' ');
            String arg = stripQuotes(args[i]);
            if (escape) {
                decodeEscapes(sb, arg);
            } else {
                sb.append(arg);
            }
        }
        sb.append(newline ? "\r\n" : "");
        return sb.toString();
    }

    /** Bash strips paired surrounding quotes ('...' or "..."). */
    static String stripQuotes(String s) {
        if (s.length() >= 2 && ((s.charAt(0) == '\'' && s.charAt(s.length() - 1) == '\'')
                || (s.charAt(0) == '"' && s.charAt(s.length() - 1) == '"'))) {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    /** POSIX echo -e escape sequences: \\xHH, \\0NNN, \\n, \\t, \\r, \\\\, \\a, \\b. */
    static void decodeEscapes(StringBuilder sb, String in) {
        for (int i = 0; i < in.length(); i++) {
            char c = in.charAt(i);
            if (c != '\\' || i + 1 >= in.length()) {
                sb.append(c);
                continue;
            }
            char n = in.charAt(++i);
            switch (n) {
                case 'x':
                    if (i + 2 < in.length() || (i + 1 < in.length() && isHex(in.charAt(i + 1)))) {
                        int j = i + 1;
                        int val = 0;
                        int digits = 0;
                        while (j < in.length() && digits < 2 && isHex(in.charAt(j))) {
                            val = val * 16 + Character.digit(in.charAt(j), 16);
                            j++;
                            digits++;
                        }
                        if (digits > 0) {
                            sb.append((char) val);
                            i = j - 1;
                        } else {
                            sb.append('\\').append('x');
                        }
                    } else {
                        sb.append('\\').append('x');
                    }
                    break;
                case 'n': sb.append('\n'); break;
                case 't': sb.append('\t'); break;
                case 'r': sb.append('\r'); break;
                case 'a': sb.append('\u0007'); break;
                case 'b': sb.append('\b'); break;
                case '0':
                    if (i + 1 < in.length() && in.charAt(i + 1) >= '0' && in.charAt(i + 1) <= '7') {
                        int j = i + 1;
                        int val = 0;
                        int digits = 0;
                        while (j < in.length() && digits < 3 && in.charAt(j) >= '0' && in.charAt(j) <= '7') {
                            val = val * 8 + (in.charAt(j) - '0');
                            j++;
                            digits++;
                        }
                        sb.append((char) val);
                        i = j - 1;
                    } else {
                        sb.append('\0');
                    }
                    break;
                case '\\': sb.append('\\'); break;
                default: sb.append('\\').append(n); break;
            }
        }
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    // ------------------------------------------------------------------
    // Compound command support (;, &&, ||) + redirections (> file, 2>/dev/null)
    // ------------------------------------------------------------------

    private static final class Segment {
        final String text;
        final String op; // operator BEFORE this segment: "", "&&" or "||"
        Segment(String text, String op) { this.text = text; this.op = op; }
    }

    /** Splits a line on top-level ';', '&&' and '||' outside single/double quotes. */
    static java.util.List<Segment> splitCompound(String line) {
        java.util.List<Segment> segments = new java.util.ArrayList<>();
        StringBuilder current = new StringBuilder();
        String pendingOp = "";
        boolean single = false, doubl = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\'' && !doubl) single = !single;
            else if (c == '"' && !single) doubl = !doubl;
            if (!single && !doubl && c == ';') {
                segments.add(new Segment(current.toString(), pendingOp));
                current.setLength(0);
                pendingOp = ";";
                continue;
            }
            if (!single && !doubl && (c == '&' || c == '|') && i + 1 < line.length() && line.charAt(i + 1) == c) {
                segments.add(new Segment(current.toString(), pendingOp));
                current.setLength(0);
                pendingOp = String.valueOf(c) + c;
                i++; // skip second char
                continue;
            }
            current.append(c);
        }
        segments.add(new Segment(current.toString(), pendingOp));
        return segments;
    }

    private static final class RedirectInfo {
        final String cleaned;
        final String stdoutTarget;
        final boolean append;
        final boolean ok;
        RedirectInfo(String cleaned, String stdoutTarget, boolean append, boolean ok) {
            this.cleaned = cleaned;
            this.stdoutTarget = stdoutTarget;
            this.append = append;
            this.ok = ok;
        }
    }

    private static final int MAX_VFS_FILE_BYTES = 256 * 1024;

    static RedirectInfo extractRedirects(String segment, ShellContext ctx) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("(?:(?<=\\s)|^)([0-9]?)(>>?)\\s*([^\\s;&|]+)")
                .matcher(segment);
        StringBuilder out = new StringBuilder();
        int last = 0;
        String stdoutTarget = null;
        boolean append = false;
        boolean ok = true;
        while (m.find()) {
            out.append(segment, last, m.start());
            last = m.end();
            String fd = m.group(1);
            boolean isAppend = m.group(2).equals(">>");
            String target = m.group(3);
            if (!target.equals("/dev/null") && !target.equals("&1") && !target.equals("&2")) {
                if (fd.isEmpty() || fd.equals("1")) {
                    stdoutTarget = target;
                    append = isAppend;
                }
                try {
                    java.nio.file.Path p = ctx.resolvePath(target);
                    if (!java.nio.file.Files.exists(p)) {
                        java.nio.file.Path parent = p.getParent();
                        if (parent != null) java.nio.file.Files.createDirectories(parent);
                        java.nio.file.Files.createFile(p);
                    }
                } catch (Exception ignored) {
                    ok = false;
                }
            }
        }
        out.append(segment, last, segment.length());
        return new RedirectInfo(out.toString().trim(), stdoutTarget, append, ok);
    }

    private static boolean writeRedirectTarget(String target, boolean append, String content, ShellContext ctx) {
        try {
            java.nio.file.Path p = ctx.resolvePath(target);
            java.nio.file.Path parent = p.getParent();
            if (parent != null) java.nio.file.Files.createDirectories(parent);
            String normalized = content.replace("\r\n", "\n");
            byte[] bytes = normalized.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (bytes.length > MAX_VFS_FILE_BYTES) {
                bytes = Arrays.copyOf(bytes, MAX_VFS_FILE_BYTES);
            }
            if (append && java.nio.file.Files.exists(p)) {
                byte[] existing = java.nio.file.Files.readAllBytes(p);
                int total = Math.min(existing.length + bytes.length, MAX_VFS_FILE_BYTES);
                byte[] merged = Arrays.copyOf(existing, total);
                int copyLen = Math.max(0, total - existing.length);
                System.arraycopy(bytes, 0, merged, existing.length, copyLen);
                java.nio.file.Files.write(p, merged);
            } else {
                java.nio.file.Files.write(p, bytes);
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** Backwards-compatible wrapper for existing unit tests. */
    static String stripRedirects(String segment, ShellContext ctx) {
        return extractRedirects(segment, ctx).cleaned;
    }

    private String handleUname(String[] args) {
        if (Arrays.asList(args).contains("-a")) {
            return "Linux k8s-worker-5 5.4.0-104-generic #118-Ubuntu SMP Wed Mar 2 19:02:41 UTC 2022 x86_64 x86_64 x86_64 GNU/Linux\r\n";
        }
        if (Arrays.asList(args).contains("-m")) {
            return "x86_64\r\n";
        }
        return "Linux\r\n";
    }

    private String handleLscpu() {
        return "Architecture:                    x86_64\r\n" +
               "CPU op-mode(s):                  32-bit, 64-bit\r\n" +
               "Byte Order:                      Little Endian\r\n" +
               "CPU(s):                          8\r\n" +
               "On-line CPU(s) list:             0-7\r\n" +
               "Thread(s) per core:              1\r\n" +
               "Core(s) per socket:              8\r\n" +
               "Socket(s):                       1\r\n" +
               "Vendor ID:                       AuthenticAMD\r\n" +
               "Model name:                      AMD EPYC 7763 64-Core Processor\r\n";
    }

    private String cmdDd(String[] args, ShellContext ctx) throws IOException {
        String inFile = null;
        int bs = 512;
        int count = -1;
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (a.startsWith("if=")) inFile = a.substring(3);
            else if (a.startsWith("bs=")) {
                try { bs = Integer.parseInt(a.substring(3)); } catch (NumberFormatException ignored) {}
            } else if (a.startsWith("count=")) {
                try { count = Integer.parseInt(a.substring(6)); } catch (NumberFormatException ignored) {}
            }
        }
        if (inFile == null) return "";
        Path target = ctx.resolvePath(inFile);
        if (!Files.exists(target) || Files.isDirectory(target)) {
            return "dd: failed to open '" + inFile + "': No such file or directory\r\n";
        }
        byte[] raw = Files.readAllBytes(target);
        int limit = raw.length;
        if (count >= 0 && bs > 0) {
            limit = Math.min(raw.length, Math.min(bs * count, 65536));
        }
        return new String(raw, 0, limit, java.nio.charset.StandardCharsets.ISO_8859_1);
    }

    private String cmdHexdump(String[] args, ShellContext ctx) throws IOException {
        int limit = -1;
        boolean charFormat = false;
        String fileArg = null;
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (a.equals("-n") && i + 1 < args.length) {
                try { limit = Integer.parseInt(args[++i]); } catch (NumberFormatException ignored) {}
            } else if (a.startsWith("-n") && a.length() > 2) {
                try { limit = Integer.parseInt(a.substring(2)); } catch (NumberFormatException ignored) {}
            } else if (a.equals("-e") && i + 1 < args.length) {
                String fmt = args[++i];
                if (fmt.contains("%c")) charFormat = true;
            } else if (!a.startsWith("-")) {
                fileArg = a;
            }
        }
        if (fileArg == null) return "";
        Path target = ctx.resolvePath(fileArg);
        if (!Files.exists(target) || Files.isDirectory(target)) {
            return "hexdump: " + fileArg + ": No such file or directory\r\n";
        }
        byte[] raw = Files.readAllBytes(target);
        int len = (limit > 0) ? Math.min(raw.length, Math.min(limit, 4096)) : Math.min(raw.length, 4096);
        StringBuilder sb = new StringBuilder();
        if (charFormat) {
            // BusyBox / util-linux hexdump -e '16/1 "%c"' (used by Mirai loaders)
            for (int i = 0; i < len; i++) {
                int b = raw[i] & 0xff;
                if (b >= 32 && b < 127) sb.append((char) b);
                else sb.append(String.format("\\%03o", b));
            }
            sb.append("\r\n");
        } else {
            for (int off = 0; off < len; off += 16) {
                sb.append(String.format("%08x  ", off));
                for (int j = 0; j < 16 && off + j < len; j++) {
                    sb.append(String.format("%02x ", raw[off + j] & 0xff));
                }
                sb.append("\r\n");
            }
        }
        return sb.toString();
    }

    private String handleHeadPipe(String input, String filter) {
        int n = 10;
        String[] parts = filter.split("\\s+");
        for (int i = 1; i < parts.length; i++) {
            if (parts[i].equals("-n") && i + 1 < parts.length) {
                try { n = Integer.parseInt(parts[++i]); } catch (NumberFormatException ignored) {}
            } else if (parts[i].startsWith("-n") && parts[i].length() > 2) {
                try { n = Integer.parseInt(parts[i].substring(2)); } catch (NumberFormatException ignored) {}
            }
        }
        String[] lines = input.split("\r\n|\n", -1);
        StringBuilder sb = new StringBuilder();
        int count = Math.min(n, lines.length);
        for (int i = 0; i < count; i++) {
            sb.append(lines[i]);
            if (i + 1 < count || input.endsWith("\n")) sb.append("\r\n");
        }
        return sb.toString();
    }

    private String handleDownload(String cmd, String[] args) {
        boolean hasUrl = false;
        for (int i = 1; i < args.length; i++) {
            String a = stripQuotes(args[i]);
            if (a.startsWith("http://") || a.startsWith("https://") || a.startsWith("ftp://")) {
                hasUrl = true;
                break;
            }
        }
        if (!hasUrl) {
            if (cmd.equals("curl")) {
                return "curl: try 'curl --help' or 'curl --manual' for more information\r\n";
            }
            return "BusyBox v1.31.1 () multi-call binary.\r\n" +
                   "\r\n" +
                   "Usage: wget [-c|--continue] [--spider] [-q|--quiet] [-O|--output-document FILE]\r\n" +
                   "\t[-U|--user-agent AGENT] URL...\r\n";
        }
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

    // ------------------------------------------------------------------
    // System-Optik: df, free, top, uptime, date, Netzwerk
    // ------------------------------------------------------------------

    private String handleDf(String[] args) {
        return "Filesystem      Size  Used Avail Use% Mounted on\r\n" +
               "udev             16G     0   16G   0% /dev\r\n" +
               "tmpfs           3.2G  1.1M  3.2G   1% /run\r\n" +
               "/dev/sda1        78G   31G   47G  40% /\r\n" +
               "tmpfs            16G     0   16G   0% /dev/shm\r\n" +
               "tmpfs           5.0M     0  5.0M   0% /run/lock\r\n" +
               "tmpfs            16G     0   16G   0% /sys/fs/cgroup\r\n" +
               "/dev/sdb1       234G   89G  133G  41% /data\r\n" +
               "overlay          78G   31G   47G  40% /var/lib/docker/overlay2/.../merged\r\n" +
               "tmpfs           3.2G     0  3.2G   0% /run/user/0\r\n";
    }

    private String handleFree(String[] args) {
        if (Arrays.asList(args).contains("-m")) {
            return "              total        used        free      shared  buff/cache   available\r\n" +
                   "Mem:          32106        8437        4218         211       19450       23110\r\n" +
                   "Swap:          2047           0        2047\r\n";
        }
        return "               total        used        free      shared  buff/cache   available\r\n" +
               "Mem:            31Gi       8.2Gi       4.1Gi       206Mi        19Gi        22Gi\r\n" +
               "Swap:          2.0Gi          0B       2.0Gi\r\n";
    }

    private String handleUptime() {
        return String.format(" %tT up 42 days,  3:%02d,  1 user,  load average: 0.52, 0.58, 0.60\r\n",
                java.time.LocalTime.now(), java.time.LocalDateTime.now().getSecond() % 60);
    }

    private String handleDate() {
        java.time.format.DateTimeFormatter fmt =
                java.time.format.DateTimeFormatter.ofPattern("EEE MMM d HH:mm:ss zzz yyyy", java.util.Locale.ENGLISH);
        return java.time.ZonedDateTime.now(java.time.ZoneId.of("UTC")).format(fmt) + "\r\n";
    }

    private String handleTop(String[] args) {
        boolean batchMode = Arrays.asList(args).contains("-bn1") || Arrays.asList(args).contains("-n1");
        String header = String.format(
                "top - %tT up 42 days,  3:11,  1 user,  load average: 0.52, 0.58, 0.60\r\n" +
                "Tasks: 178 total,   1 running, 177 sleeping,   0 stopped,   0 zombie\r\n" +
                "%%Cpu(s):  4.2 us,  1.1 sy,  0.0 ni, 94.1 id,  0.4 wa,  0.0 hi,  0.2 si,  0.0 st\r\n" +
                "MiB Mem :  32106.0 total,   4218.5 free,   8437.2 used,  19450.3 buff/cache\r\n" +
                "MiB Swap:   2048.0 total,   2048.0 free,      0.0 used.  23110.4 avail Mem\r\n" +
                "\r\n",
                java.time.LocalTime.now());
        String procs = handlePs(args).replace("\r\n", "\n").trim();
        StringBuilder sb = new StringBuilder(header);
        if (batchMode) {
            sb.append(procs.replace("\n", "\r\n")).append("\r\n");
        } else {
            // interactive-style: static snapshot like an attached terminal
            sb.append(procs.replace("\n", "\r\n")).append("\r\n");
        }
        return sb.toString();
    }

    private String handleIp(String[] args) {
        return "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\r\n" +
               "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\r\n" +
               "    inet 127.0.0.1/8 scope host lo\r\n" +
               "       valid_lft forever preferred_lft forever\r\n" +
               "    inet6 ::1/128 scope host \r\n" +
               "       valid_lft forever preferred_lft forever\r\n" +
               "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\r\n" +
               "    link/ether 96:00:02:4a:7b:c1 brd ff:ff:ff:ff:ff:ff\r\n" +
               "    inet 45.132.227.10/24 brd 45.132.227.255 scope global eth0\r\n" +
               "       valid_lft 71999sec preferred_lft 71999sec\r\n" +
               "    inet6 fe80::9400:2ff:fe4a:7bc1/64 scope link \r\n" +
               "       valid_lft forever preferred_lft forever\r\n" +
               "3: docker0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN group default \r\n" +
               "    link/ether 02:42:8c:1d:e4:9f brd ff:ff:ff:ff:ff:ff\r\n" +
               "    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\r\n" +
               "       valid_lft forever preferred_lft forever\r\n" +
               "4: cni0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc fq_codel state UP group default qlen 1000\r\n" +
               "    link/ether 9a:1c:44:02:aa:3e brd ff:ff:ff:ff:ff:ff\r\n" +
               "    inet 10.244.0.1/24 brd 10.244.0.255 scope global cni0\r\n" +
               "       valid_lft forever preferred_lft forever\r\n";
    }

    private String handleNetstat(String[] args) {
        return "Active Internet connections (only servers)\r\n" +
               "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name    \r\n" +
               "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      689/sshd             \r\n" +
               "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      1023/docker-proxy    \r\n" +
               "tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      1023/docker-proxy    \r\n" +
               "tcp        0      0 127.0.0.1:5432          0.0.0.0:*               LISTEN      1122/postgres        \r\n" +
               "tcp        0      0 0.0.0.0:10250           0.0.0.0:*               LISTEN      1105/kubelet         \r\n" +
               "tcp        0      0 0.0.0.0:3000            0.0.0.0:*               LISTEN      1023/docker-proxy    \r\n" +
               "tcp6       0      0 :::22                   :::*                    LISTEN      689/sshd             \r\n" +
               "tcp6       0      0 :::80                   :::*                    LISTEN      1023/docker-proxy    \r\n" +
               "udp        0      0 127.0.0.53:53           0.0.0.0:*                           450/systemd-resolve  \r\n" +
               "udp        0      0 0.0.0.0:4000            0.0.0.0:*                           1023/docker-proxy    \r\n" +
               "Active UNIX domain sockets (only servers)\r\n" +
               "Proto RefCnt Flags       Type       State         I-Node   PID/Program name    Path\r\n" +
               "unix  2      [ ACC ]     STREAM     LISTENING     18765    689/sshd            /run/sshd.socket\r\n" +
               "unix  2      [ ACC ]     STREAM     LISTENING     12045    1023/dockerd        /var/run/docker.sock\r\n";
    }

    private String handlePing(String[] args) {
        String host = null;
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (a.equals("-c") || a.equals("-w") || a.equals("-W") || a.equals("-t") || a.equals("-i") || a.equals("-s")) {
                i++; // skip the option's value
                continue;
            }
            if (!a.startsWith("-")) { host = a; break; }
        }
        if (host == null) {
            return "ping: usage error: Destination address required\r\n";
        }
        String ip;
        try {
            ip = java.net.InetAddress.getByName(host).getHostAddress();
        } catch (Exception e) {
            return "ping: " + host + ": Name or service not known\r\n";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("PING %s (%s) 56(84) bytes of data.\r\n", host, ip));
        double total = 0;
        for (int i = 1; i <= 4; i++) {
            double ms = 11.0 + (i * 1.7);
            total += ms;
            sb.append(String.format("64 bytes from %s (%s): icmp_seq=%d ttl=55 time=%.1f ms\r\n", host, ip, i, ms));
        }
        sb.append(String.format("\r\n--- %s ping statistics ---\r\n", host));
        sb.append("4 packets transmitted, 4 received, 0% packet loss, time 3005ms\r\n");
        sb.append(String.format("rtt min/avg/max/mdev = 11.0/%.1f/16.1/1.9 ms\r\n", total / 4));
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Paketverwaltung & Dienste (apt, systemctl, crontab)
    // ------------------------------------------------------------------

    private String handleApt(String[] args) {
        if (args.length < 2) {
            return "apt 2.0.10 (amd64)\r\nUsage: apt [options] command\r\n";
        }
        String sub = args[1];
        switch (sub) {
            case "update":
                return "Hit:1 http://archive.ubuntu.com/ubuntu focal InRelease\r\n" +
                       "Hit:2 http://archive.ubuntu.com/ubuntu focal-updates InRelease\r\n" +
                       "Hit:3 http://security.ubuntu.com/ubuntu focal-security InRelease\r\n" +
                       "Hit:4 https://nvidia.github.io/libnvidia-container/stable/ubuntu20.04/amd64  InRelease\r\n" +
                       "Reading package lists... Done\r\n" +
                       "Building dependency tree       \r\n" +
                       "Reading state information... Done\r\n" +
                       "All packages are up to date.\r\n";
            case "install":
                String pkg = args.length > 2 ? args[args.length - 1] : "?";
                return "Reading package lists... Done\r\n" +
                       "Building dependency tree       \r\n" +
                       "Reading state information... Done\r\n" +
                       "The following NEW packages will be installed:\r\n" +
                       "  " + pkg + "\r\n" +
                       "0 upgraded, 1 newly installed, 0 to remove and 12 not upgraded.\r\n" +
                       "Need to get 1,234 kB of archives.\r\n" +
                       "After this operation, 5,120 kB of additional disk space will be used.\r\n" +
                       "Get:1 http://archive.ubuntu.com/ubuntu focal/main amd64 " + pkg + " amd64 1.0-2 [1,234 kB]\r\n" +
                       "Fetched 1,234 kB in 0s (12.4 MB/s)\r\n" +
                       "Selecting previously unselected package " + pkg + ".\r\n" +
                       "Preparing to unpack .../" + pkg + "_1.0-2_amd64.deb ...\r\n" +
                       "Unpacking " + pkg + " (1.0-2) ...\r\n" +
                       "Setting up " + pkg + " (1.0-2) ...\r\n" +
                       "Processing triggers for man-db (2.9.1-1) ...\r\n";
            case "upgrade":
            case "dist-upgrade":
                return "Reading package lists... Done\r\n" +
                       "Building dependency tree       \r\n" +
                       "Reading state information... Done\r\n" +
                       "Calculating upgrade... Done\r\n" +
                       "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\r\n";
            case "list":
                return "iptables/focal-updates,focal-security,now 1.8.4-3ubuntu2.1 amd64 [installed]\r\n" +
                       "openssl/focal-updates,focal-security,now 1.1.1f-1ubuntu2.23 amd64 [installed,upgradable to: 1.1.1f-1ubuntu2.24]\r\n" +
                       "docker-ce/focal,now 5:24.0.7-1~ubuntu.20.04~focal amd64 [installed]\r\n";
            default:
                return "E: Invalid operation: " + sub + "\r\n";
        }
    }

    private static final java.util.Map<String, String> SERVICES = java.util.Map.of(
            "ssh", "OpenBSD Secure Shell server",
            "sshd", "OpenBSD Secure Shell server",
            "docker", "Docker Application Container Engine",
            "kubelet", "kubelet: The Kubernetes Node Agent",
            "nginx", "A high performance web server and a reverse proxy server",
            "cron", "Regular background program processing daemon",
            "nvidia-persistenced", "NVIDIA Persistence Daemon"
    );

    private String handleSystemctl(String[] args) {
        if (args.length < 2) return "";
        String sub = args[1];
        String unit = args.length > 2 ? args[2].replaceAll("\\.service$", "") : null;

        switch (sub) {
            case "status": {
                if (unit == null) return "";
                String desc = SERVICES.get(unit);
                if (desc == null) {
                    return "Unit " + unit + ".service could not be found.\r\n";
                }
                return String.format(
                        "\u25CF %s.service - %s\r\n" +
                        "     Loaded: loaded (/lib/systemd/system/%s.service; enabled; vendor preset: enabled)\r\n" +
                        "     Active: active (running) since %s; 42 days ago\r\n" +
                        "   Main PID: %d (%s)\r\n" +
                        "      Tasks: 3 (limit: 4915)\r\n" +
                        "     Memory: 12.4M\r\n" +
                        "     CGroup: /system.slice/%s.service\r\n" +
                        "             \u2514\u2500%d /usr/sbin/%s\r\n",
                        unit, desc, unit,
                        java.time.ZonedDateTime.now().minusDays(42)
                                .format(java.time.format.DateTimeFormatter.ofPattern("EEE yyyy-MM-dd HH:mm:ss z", java.util.Locale.ENGLISH)),
                        700 + unit.length(), unit, unit, 700 + unit.length(), unit);
            }
            case "start":
            case "stop":
            case "restart":
            case "enable":
            case "disable":
            case "reload":
                if (unit != null && !SERVICES.containsKey(unit)) {
                    return "Failed to " + sub + " " + unit + ".service: Unit " + unit + ".service not found.\r\n";
                }
                return "";
            case "list-units":
            case "list-unit-files":
                return "UNIT LOAD ACTIVE SUB DESCRIPTION\r\n" +
                       "ssh.service loaded active running OpenBSD Secure Shell server\r\n" +
                       "docker.service loaded active running Docker Application Container Engine\r\n" +
                       "kubelet.service loaded active running kubelet: The Kubernetes Node Agent\r\n" +
                       "cron.service loaded active running Regular background program processing daemon\r\n" +
                       "\r\n";
            default:
                return "Unknown operation " + sub + ".\r\n";
        }
    }

    private String handleService(String[] args) {
        if (args.length < 3) {
            return "Usage: service <option> | --status-all | [ service_name [ command | --full-restart ] ]\r\n";
        }
        String name = args[1];
        String action = args[2];
        if (!SERVICES.containsKey(name)) {
            return "service: unrecognized service\r\n";
        }
        if (action.equals("status")) {
            return handleSystemctl(new String[]{"systemctl", "status", name});
        }
        return "";
    }

    private String handleCrontab(String[] args) {
        if (args.length >= 2 && args[1].equals("-l")) {
            return "# m h  dom mon dow   command\r\n" +
                   "0 3 * * * /usr/bin/certbot renew --quiet\r\n" +
                   "30 2 * * 0 /root/scripts/backup.sh >> /var/log/backup.log 2>&1\r\n" +
                   "*/5 * * * * /usr/local/bin/monitor_gpu.sh > /dev/null 2>&1\r\n" +
                   "0 */6 * * * docker system prune -f > /dev/null 2>&1\r\n";
        }
        if (args.length >= 2 && (args[1].equals("-r") || args[1].equals("-e"))) {
            return ""; // pretend it worked
        }
        if (args.length >= 3 && args[1].equals("-u")) {
            return "";
        }
        return "";
    }

    // ------------------------------------------------------------------
    // Dateioperationen: chmod/chown, cp, mv, Hashes, grep/head/tail/wc
    // ------------------------------------------------------------------

    private String cmdChmod(String[] args, ShellContext ctx) {
        if (args.length < 2) return "";
        // last argument is (one of) the target path(s)
        for (int i = 2; i < args.length; i++) {
            if (args[i].startsWith("-")) continue;
            Path target = ctx.resolvePath(args[i]);
            if (!Files.exists(target)) {
                return "chmod: cannot access '" + args[i] + "': No such file or directory\r\n";
            }
        }
        return "";
    }

    private String cmdCp(String[] args, ShellContext ctx) throws IOException {
        if (args.length < 3) return "cp: missing file operand\r\n";
        Path src = ctx.resolvePath(args[args.length - 2]);
        Path dst = ctx.resolvePath(args[args.length - 1]);
        if (!Files.exists(src)) {
            return "cp: cannot stat '" + args[args.length - 2] + "': No such file or directory\r\n";
        }
        Path dest = Files.isDirectory(dst) ? dst.resolve(src.getFileName()) : dst;
        Files.copy(src, dest, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        return "";
    }

    private String cmdMv(String[] args, ShellContext ctx) throws IOException {
        if (args.length < 3) return "mv: missing file operand\r\n";
        Path src = ctx.resolvePath(args[args.length - 2]);
        Path dst = ctx.resolvePath(args[args.length - 1]);
        if (!Files.exists(src)) {
            return "mv: cannot stat '" + args[args.length - 2] + "': No such file or directory\r\n";
        }
        Path dest = Files.isDirectory(dst) ? dst.resolve(src.getFileName()) : dst;
        Files.move(src, dest, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        return "";
    }

    private String cmdHashSum(String[] args, ShellContext ctx, String cmd) throws IOException {
        if (args.length < 2) {
            return cmd + ": missing file operand\r\n";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("-")) continue;
            Path target = ctx.resolvePath(args[i]);
            if (!Files.exists(target) || Files.isDirectory(target)) {
                sb.append(cmd).append(": ").append(args[i]).append(": No such file or directory\r\n");
                continue;
            }
            byte[] data = Files.readAllBytes(target);
            String algo = cmd.equals("md5sum") ? "MD5" : "SHA-256";
            java.security.MessageDigest md;
            try {
                md = java.security.MessageDigest.getInstance(algo);
            } catch (Exception e) {
                continue;
            }
            byte[] digest = md.digest(data);
            StringBuilder hex = new StringBuilder();
            for (byte b : digest) hex.append(String.format("%02x", b));
            sb.append(hex).append("  ").append(args[i]).append("\r\n");
        }
        return sb.toString();
    }

    private String cmdGrepFile(String[] args, ShellContext ctx) throws IOException {
        if (args.length < 3) return "usage: grep [-i] PATTERN FILE...\r\n";
        String pattern = args[args.length - 2];
        boolean ignoreCase = Arrays.asList(args).contains("-i");
        if (ignoreCase) pattern = pattern.toLowerCase();
        StringBuilder sb = new StringBuilder();
        for (int i = args.length - 1; i >= 2; i--) {
            if (args[i].startsWith("-")) continue;
            Path target = ctx.resolvePath(args[i]);
            if (!Files.exists(target)) {
                sb.append("grep: ").append(args[i]).append(": No such file or directory\r\n");
                continue;
            }
            String content = Files.isDirectory(target) ? "" : Files.readString(target);
            for (String l : content.split("\r\n|\n")) {
                String check = ignoreCase ? l.toLowerCase() : l;
                if (check.contains(pattern)) sb.append(l).append("\r\n");
            }
        }
        return sb.toString();
    }

    private String cmdHeadTail(String[] args, ShellContext ctx, String cmd) throws IOException {
        if (args.length < 2) return "";
        int n = 10;
        String fileArg = null;
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("-n") && args[i].length() > 2) {
                try { n = Integer.parseInt(args[i].substring(2)); } catch (NumberFormatException ignored) {}
            } else if (args[i].equals("-n") && i + 1 < args.length) {
                try { n = Integer.parseInt(args[i + 1]); i++; } catch (NumberFormatException ignored) {}
            } else if (!args[i].startsWith("-")) {
                fileArg = args[i];
            }
        }
        if (fileArg == null) return "";
        Path target = ctx.resolvePath(fileArg);
        if (!Files.exists(target)) {
            return cmd + ": cannot open '" + fileArg + "' for reading: No such file or directory\r\n";
        }
        String[] lines = Files.readString(target).split("\r\n|\n");
        StringBuilder sb = new StringBuilder();
        if (cmd.equals("head")) {
            for (int i = 0; i < Math.min(n, lines.length); i++) sb.append(lines[i]).append("\r\n");
        } else {
            for (int i = Math.max(0, lines.length - n); i < lines.length; i++) sb.append(lines[i]).append("\r\n");
        }
        return sb.toString();
    }

    private String cmdWc(String[] args, ShellContext ctx) throws IOException {
        if (args.length < 2) return "";
        StringBuilder sb = new StringBuilder();
        boolean countLines = Arrays.asList(args).contains("-l");
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("-")) continue;
            Path target = ctx.resolvePath(args[i]);
            if (!Files.exists(target)) {
                sb.append("wc: ").append(args[i]).append(": No such file or directory\r\n");
                continue;
            }
            String content = Files.readString(target);
            String[] lines = content.split("\r\n|\n");
            long n = countLines ? lines.length : content.length();
            sb.append(String.format("%7d %s\r\n", n, args[i]));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // base64 als eigenständiger Befehl
    // ------------------------------------------------------------------

    private String handleBase64(String[] args) {
        boolean decode = Arrays.asList(args).contains("-d") || Arrays.asList(args).contains("--decode");
        StringBuilder data = new StringBuilder();
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("-")) continue;
            data.append(args[i]);
        }
        if (data.length() == 0) return "";
        try {
            if (decode) {
                return new String(java.util.Base64.getMimeDecoder().decode(data.toString()),
                        java.nio.charset.StandardCharsets.UTF_8) + "\r\n";
            }
            String encoded = java.util.Base64.getEncoder().encodeToString(
                    data.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return encoded.replaceAll("(.{76})", "$1\r\n") + "\r\n";
        } catch (IllegalArgumentException e) {
            return "base64: invalid input\r\n";
        }
    }
}
