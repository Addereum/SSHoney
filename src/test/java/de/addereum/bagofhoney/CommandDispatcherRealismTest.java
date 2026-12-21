package de.addereum.bagofhoney;

import de.addereum.bagofhoney.shell.CommandDispatcher;
import de.addereum.bagofhoney.shell.ShellContext;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies the "realistic server" behaviour of the fake shell: attackers
 * running apt/systemctl/crontab/etc. must get believable output, and file
 * operations must stay inside the isolated VFS.
 */
class CommandDispatcherRealismTest {

    private ShellContext ctx;
    private CommandDispatcher dispatcher;

    private String run(String cmd) {
        if (ctx == null) ctx = new ShellContext("203.0.113.5", 44444);
        if (dispatcher == null) dispatcher = new CommandDispatcher(null, null, "TEST");
        return dispatcher.execute(cmd, ctx);
    }

    @Test
    void aptUpdateLooksReal() {
        String out = run("apt update");
        assertTrue(out.contains("Hit:1 http://archive.ubuntu.com/ubuntu focal InRelease"));
        assertTrue(out.contains("All packages are up to date."));
    }

    @Test
    void aptInstallInstallsPackage() {
        String out = run("apt install -y htop");
        assertTrue(out.contains("Setting up htop"));
        assertTrue(out.contains("Processing triggers"));
    }

    @Test
    void systemctlStatusKnownService() {
        String out = run("systemctl status ssh");
        assertTrue(out.contains("active (running)"));
        assertTrue(out.contains("OpenBSD Secure Shell server"));
    }

    @Test
    void systemctlStatusUnknownService() {
        String out = run("systemctl status banana");
        assertTrue(out.contains("could not be found"));
    }

    @Test
    void serviceAliasWorks() {
        String out = run("service docker status");
        assertTrue(out.contains("active (running)"));
    }

    @Test
    void crontabListShowsEntries() {
        String out = run("crontab -l");
        assertTrue(out.contains("certbot renew"));
    }

    @Test
    void dfFreeUptimeNetstatHaveOutput() {
        assertTrue(run("df -h").contains("/dev/sda1"));
        assertTrue(run("free -h").contains("Mem:"));
        assertTrue(run("free -m").contains("Mem:"));
        assertTrue(run("uptime").contains("load average"));
        assertTrue(run("netstat -tlnp").contains("LISTEN"));
        assertTrue(run("ss -tlnp").contains("LISTEN"));
        assertTrue(run("ip a").contains("eth0"));
        assertTrue(run("ifconfig").contains("eth0"));
    }

    @Test
    void topShowsProcesses() {
        String out = run("top -bn1");
        assertTrue(out.contains("load average"));
        assertTrue(out.contains("/sbin/init"));
    }

    @Test
    void pingResolvesAndAnswers() {
        String out = run("ping -c 4 example.com");
        assertTrue(out.contains("PING example.com"));
        assertTrue(out.contains("4 received"));
    }

    @Test
    void sudoIsStripped() {
        assertEquals(run("whoami"), run("sudo whoami"));
        assertTrue(run("sudo apt update").contains("All packages are up to date."));
    }

    @Test
    void base64RoundtripViaPipe() {
        String encoded = run("echo hello | base64");
        assertTrue(encoded.trim().contains("aGVsbG8"), "encode: " + encoded);
        String decoded = dispatcher.execute("echo aGVsbG8= | base64 -d", ctx);
        assertTrue(decoded.contains("hello"), "decode: " + decoded);
    }

    @Test
    void chmodCpMvWorkInsideVfs() {
        assertTrue(run("touch /root/a.txt").isEmpty());
        assertEquals("", run("chmod +x /root/a.txt"));
        assertTrue(run("chmod +x /root/missing.txt").contains("No such file or directory"));
        assertEquals("", run("cp /root/a.txt /root/b.txt"));
        assertTrue(run("ls /root").contains("b.txt"));
        assertEquals("", run("mv /root/b.txt /root/c.txt"));
        assertTrue(run("ls /root").contains("c.txt"));
        assertFalse(run("ls /root").contains("b.txt"));
    }

    @Test
    void hashesAreCorrect() throws Exception {
        ctx = new ShellContext("203.0.113.5", 44444);
        java.nio.file.Files.writeString(ctx.getVfs().getPath("/root/hello.txt"), "hello\n");
        String md5 = run("md5sum /root/hello.txt");
        assertTrue(md5.startsWith("b1946ac92492d2347c6235b4d2611184"), "md5: " + md5);
        String sha = run("sha256sum /root/hello.txt");
        assertTrue(sha.startsWith("5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"), "sha: " + sha);
    }

    @Test
    void grepHeadTailWcOnVfsFiles() {
        assertTrue(run("grep root /etc/passwd").contains("root:x:0:0"));
        assertTrue(run("grep -i ROOT /etc/passwd").contains("root:x:0:0"));
        assertTrue(run("head -n 2 /etc/passwd").contains("root:x:0:0"));
        assertTrue(run("tail -n 1 /etc/passwd").contains("devops"));
        assertTrue(run("wc -l /etc/passwd").contains("/etc/passwd"));
    }

    @Test
    void hostnameAndDate() {
        assertTrue(run("hostname").contains("k8s-worker-5"));
        assertTrue(run("date").contains("UTC"));
    }

    @Test
    void miraiElfHeaderAndBusyboxProbesWork() {
        String ddOut = run("/bin/busybox dd bs=52 count=1 if=/bin/ls");
        assertEquals(52, ddOut.length());
        assertEquals(0x7f, ddOut.charAt(0));
        assertEquals('E', ddOut.charAt(1));
        assertEquals('L', ddOut.charAt(2));
        assertEquals('F', ddOut.charAt(3));
        assertEquals(0x02, ddOut.charAt(4)); // ELFCLASS64
        assertEquals(0x3e, ddOut.charAt(18)); // EM_X86_64

        String hexOut = run("/bin/busybox hexdump -n 52 /bin/ls");
        assertTrue(hexOut.contains("7f 45 4c 46"), "hexdump: " + hexOut);

        String catPipe = run("/bin/busybox cat /bin/ls | head -n 1");
        assertTrue(catPipe.startsWith("\u007fELF"), "cat /bin/ls should return ELF header");

        String wgetProbe = run("/bin/busybox wget;/bin/busybox echo -ne '\\x59\\x42\\x5a\\x50\\x44\\x52'");
        assertTrue(wgetProbe.contains("Usage: wget"), "wget usage: " + wgetProbe);
        assertTrue(wgetProbe.contains("YBZPDR"), "busybox echo hex: " + wgetProbe);
    }

    @Test
    void redirectWritesContentForWritabilityTests() {
        assertEquals("", run("echo WTESTDIR > /dev/shm/.wt"));
        assertEquals("WTESTDIR\r\n", run("cat /dev/shm/.wt"));

        assertEquals("", run("echo SECOND >> /dev/shm/.wt"));
        String both = run("cat /dev/shm/.wt");
        assertTrue(both.contains("WTESTDIR") && both.contains("SECOND"), "append: " + both);
    }

    @Test
    void cpuinfoNprocAndRouterShellAliasesWork() {
        assertEquals("8\r\n", run("nproc"));
        assertEquals("x86_64\r\n", run("arch"));
        assertTrue(run("cat /proc/cpuinfo").contains("AMD EPYC"));
        assertTrue(run("lscpu").contains("x86_64"));
        assertEquals("", run("enable"));
        assertEquals("", run("shell"));
        assertEquals("", run("system"));
    }
}
