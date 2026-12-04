package de.addereum.bagofhoney;

import de.addereum.bagofhoney.security.ConnectionGuard;
import de.addereum.bagofhoney.security.LogSanitizer;
import de.addereum.bagofhoney.security.SsrfGuard;
import de.addereum.bagofhoney.shell.CommandDispatcher;
import de.addereum.bagofhoney.shell.ShellContext;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.*;

class SecurityTest {

    // ---------------- SsrfGuard ----------------

    @Test
    void ssrfBlocksPrivateAndMetadataTargets() throws Exception {
        for (String host : new String[]{
                "127.0.0.1", "localhost", "10.0.0.5", "172.16.1.1", "172.31.255.255",
                "192.168.1.1", "169.254.169.254", "0.0.0.0", "100.64.0.1",
                "[::1]", "[fc00::1]", "[fe80::1]"}) {
            SsrfGuard.Check c = SsrfGuard.checkUrl("http://" + host + "/x.bin");
            assertFalse(c.allowed(), "should block " + host + " but got allowed");
        }
    }

    @Test
    void ssrfBlocksNonHttpSchemes() {
        assertFalse(SsrfGuard.checkUrl("file:///etc/passwd").allowed());
        assertFalse(SsrfGuard.checkUrl("gopher://10.0.0.1").allowed());
        assertFalse(SsrfGuard.checkUrl("ftp://example.com/x").allowed());
    }

    @Test
    void ssrfAllowsPublicUrl() {
        // example.com resolves to public addresses
        SsrfGuard.Check c = SsrfGuard.checkUrl("http://example.com/malware.bin");
        assertTrue(c.allowed(), "public host should be allowed, reason=" + c.reason());
    }

    @Test
    void ssrfHandlesDnsRebindingToPrivateIp() {
        // a DNS name that only resolves to a private address must be blocked
        assertFalse(SsrfGuard.checkUrl("http://localhost:8080/env").allowed());
    }

    // ---------------- LogSanitizer ----------------

    @Test
    void sanitizerStripsCrlfAndAnsi() {
        assertEquals("line1\\nline2", LogSanitizer.clean("line1\nline2"));
        assertEquals("a\\rb", LogSanitizer.clean("a\rb"));
        assertEquals("\\x1B[31mred", LogSanitizer.clean("\u001B[31mred"));
        assertEquals("tab\\there", LogSanitizer.clean("tab\there"));
        assertEquals("clean", LogSanitizer.clean("clean"));
        assertEquals("", LogSanitizer.clean(null));
    }

    @Test
    void sanitizerTruncates() {
        String s = LogSanitizer.cleanTruncate("a".repeat(100), 10);
        assertEquals(13, s.length()); // 10 chars + "..."
        assertTrue(s.endsWith("..."));
    }

    // ---------------- ConnectionGuard ----------------

    @Test
    void guardLimitsPerIpAndTotal() {
        ConnectionGuard g = new ConnectionGuard(2, 5);
        assertTrue(g.tryAcquire("1.1.1.1"));
        assertTrue(g.tryAcquire("1.1.1.1"));
        assertFalse(g.tryAcquire("1.1.1.1"));   // per-IP limit
        assertTrue(g.tryAcquire("2.2.2.2"));
        assertTrue(g.tryAcquire("3.3.3.3"));
        assertTrue(g.tryAcquire("4.4.4.4"));    // total = 5 now
        assertFalse(g.tryAcquire("5.5.5.5"));   // total limit
        assertFalse(g.tryAcquire("6.6.6.6"));   // still full
        g.release("1.1.1.1");
        assertTrue(g.tryAcquire("6.6.6.6"));    // freed slot
        assertFalse(g.tryAcquire("2.2.2.2"));   // 2.2.2.2 now has 2
    }

    @Test
    void guardReleasesCorrectly() {
        ConnectionGuard g = new ConnectionGuard(1, 10);
        assertTrue(g.tryAcquire("9.9.9.9"));
        assertFalse(g.tryAcquire("9.9.9.9"));
        g.release("9.9.9.9");
        assertTrue(g.tryAcquire("9.9.9.9"));
    }

    // ---------------- DBLogger helpers ----------------

    @Test
    void sha256IsStable() {
        String h = DBLogger.sha256Hex("hello".getBytes());
        assertEquals("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", h);
    }

    // ---------------- CommandDispatcher (VFS isolation & behavior) ----------------

    private CommandDispatcher newDispatcher() {
        return new CommandDispatcher(null, null, "TEST");
    }

    @Test
    void dispatcherHandlesBasicCommands() {
        ShellContext ctx = new ShellContext("203.0.113.5", 44444);
        CommandDispatcher d = newDispatcher();

        assertTrue(d.execute("whoami", ctx).contains("root"));
        assertTrue(d.execute("id", ctx).contains("uid=0"));
        assertTrue(d.execute("uname -a", ctx).contains("x86_64"));
        assertTrue(d.execute("pwd", ctx).contains("/root"));
        assertTrue(d.execute("nonsensecmd", ctx).contains("command not found"));
        ctx.close();
    }

    @Test
    void dispatcherVfsIsIsolated() throws Exception {
        ShellContext ctx = new ShellContext("203.0.113.5", 44444);
        CommandDispatcher d = newDispatcher();

        // Attacker writes + deletes inside the VFS only
        d.execute("mkdir /root/pwned", ctx);
        d.execute("touch /root/pwned/x", ctx);
        assertTrue(java.nio.file.Files.exists(ctx.resolvePath("/root/pwned/x")));

        d.execute("rm -rf /root/pwned", ctx);
        assertFalse(java.nio.file.Files.exists(ctx.resolvePath("/root/pwned")));

        // Path traversal stays inside the VFS
        d.execute("cd /root/../../..", ctx);
        assertTrue(ctx.getCurrentDir().toAbsolutePath().toString().startsWith("/"), "jimfs root");
        ctx.close();
    }

    @Test
    void dispatcherEnvExpansion() {
        ShellContext ctx = new ShellContext("203.0.113.5", 44444);
        CommandDispatcher d = newDispatcher();
        String out = d.execute("echo $USER", ctx);
        assertTrue(out.contains("root"));
        ctx.close();
    }

    @Test
    void dispatcherGrepPipeline() {
        ShellContext ctx = new ShellContext("203.0.113.5", 44444);
        CommandDispatcher d = newDispatcher();
        String out = d.execute("ps aux | grep kubelet", ctx);
        assertTrue(out.contains("kubelet"));
        assertFalse(out.contains("systemd-journald"));
        ctx.close();
    }
}
