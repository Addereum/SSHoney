package de.addereum.bagofhoney;

import de.addereum.bagofhoney.mysql.MysqlHoney;
import de.addereum.bagofhoney.security.NoiseFilter;
import de.addereum.bagofhoney.shell.CommandDispatcher;
import de.addereum.bagofhoney.shell.ShellContext;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ProtocolRealismTest {

    // ------------------------------------------------------------------
    // Compound commands: the Mirai-style takeover line
    // ------------------------------------------------------------------

    @Test
    void miraiRedirectionChainSucceedsSilently() {
        CommandDispatcher d = new CommandDispatcher(null, null, "SSH");
        ShellContext ctx = new ShellContext("1.2.3.4", 4444);
        String out = d.execute(
                ">/var/run/.x&&cd /var/run;>/mnt/.x&&cd /mnt;>/usr/.x&&cd /usr;>/dev/.x&&cd /dev;"
              + ">/dev/shm/.x&&cd /dev/shm;>/tmp/.x&&cd /tmp;>/var/.x&&cd /var;"
              + "/bin/busybox echo -e '\\x54\\x4c\\x56\\x45\\x56\\x57'", ctx);
        // the bot expects the hex-decoded magic string as the answer
        assertEquals("TLVEVW\r\n", out);
    }

    @Test
    void busyboxEchoHexDecodes() {
        CommandDispatcher d = new CommandDispatcher(null, null, "SSH");
        ShellContext ctx = new ShellContext("1.2.3.4", 4444);
        String out = d.execute("busybox echo -e \"\\x6F\\x6B\"", ctx);
        assertEquals("ok\r\n", out);
    }

    @Test
    void absolutePathEchoWorks() {
        CommandDispatcher d = new CommandDispatcher(null, null, "SSH");
        ShellContext ctx = new ShellContext("1.2.3.4", 4444);
        String out = d.execute("/bin/echo hello", ctx);
        assertEquals("hello\r\n", out);
    }

    @Test
    void redirectFileIsCreated() {
        CommandDispatcher d = new CommandDispatcher(null, null, "SSH");
        ShellContext ctx = new ShellContext("1.2.3.4", 4444);
        String out = d.execute(">/tmp/mirai_test;ls /tmp", ctx);
        assertTrue(out.contains("mirai_test"));
    }

    @Test
    void andChainStopsOnFailure() {
        CommandDispatcher d = new CommandDispatcher(null, null, "SSH");
        ShellContext ctx = new ShellContext("1.2.3.4", 4444);
        String out = d.execute("nosuchcmd123 && echo SHOULD_NOT_APPEAR", ctx);
        assertFalse(out.contains("SHOULD_NOT_APPEAR"));
    }

    @Test
    void orChainRunsFallback() {
        CommandDispatcher d = new CommandDispatcher(null, null, "SSH");
        ShellContext ctx = new ShellContext("1.2.3.4", 4444);
        String out = d.execute("nosuchcmd123 || echo fallback_ran", ctx);
        assertTrue(out.contains("fallback_ran"));
    }

    @Test
    void quotedSemicolonIsNotSplit() {
        CommandDispatcher d = new CommandDispatcher(null, null, "SSH");
        ShellContext ctx = new ShellContext("1.2.3.4", 4444);
        String out = d.execute("echo 'a;b'", ctx);
        assertEquals("a;b\r\n", out);
    }

    @Test
    void echoNetAndEscapes() {
        CommandDispatcher d = new CommandDispatcher(null, null, "SSH");
        ShellContext ctx = new ShellContext("1.2.3.4", 4444);
        assertEquals("a\nb\r\n", d.execute("echo -e 'a\\nb'", ctx));
        assertEquals("ab", d.execute("echo -n ab", ctx));
    }

    // ------------------------------------------------------------------
    // Noise filter
    // ------------------------------------------------------------------

    @Test
    void httpRequestsAreNoise() {
        assertTrue(NoiseFilter.isNoise("GET / HTTP/1.1\r\n"));
        assertTrue(NoiseFilter.isNoise("POST /api/x HTTP/1.0"));
        assertTrue(NoiseFilter.isNoise("Accept-Encoding: gzip"));
        assertTrue(NoiseFilter.isNoise("User-Agent: visionheight.com/scan Mozilla/5.0"));
    }

    @Test
    void binaryGarbageIsNoise() {
        assertTrue(NoiseFilter.isNoise("\u0016\u0003\u0001\u0005\u0000\u0001\u0000\u0005\u0003\u0003")); // TLS hello
        assertTrue(NoiseFilter.isNoise("\u0005\u0002\u0000\u0002")); // SOCKS greeting
        assertTrue(NoiseFilter.isNoise("î\u0001\u0000\u0000ê\u0003\u0003\u0012Ow§K"));
    }

    @Test
    void realCommandsAreNotNoise() {
        assertFalse(NoiseFilter.isNoise("uname -a"));
        assertFalse(NoiseFilter.isNoise("/bin/busybox echo -e '\\x4b\\x56'"));
        assertFalse(NoiseFilter.isNoise("config set dir /etc/cron.d/"));
        assertFalse(NoiseFilter.isNoise("GET /"));
        assertFalse(NoiseFilter.isNoise("netstat -tulpn 2>/dev/null | grep LISTEN"));
    }

    // ------------------------------------------------------------------
    // MySQL handshake parsing
    // ------------------------------------------------------------------

    @Test
    void mysqlHandshakeResponseParses() throws IOException {
        // Handshake Response 41: caps(4, PLUGIN_AUTH set = 0x000E0A85) maxpkt(4)
        // charset(1) reserved(23) user NUL lenenc-auth db NUL
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(0x85); b.write(0x0A); b.write(0x0E); b.write(0x00);
        b.write(new byte[28]); // max packet (4) + charset (1) + reserved (23)
        b.write("admin".getBytes(StandardCharsets.UTF_8)); b.write(0);
        b.write(20);
        b.write(new byte[20]); // lenenc auth response
        b.write("mydb".getBytes(StandardCharsets.UTF_8)); b.write(0);
        byte[] resp = b.toByteArray();
        String[] creds = MysqlHoney.parseHandshake(resp);
        assertEquals("admin", creds[0]);
        assertEquals("mydb", creds[2]);
        assertFalse(creds[1].isEmpty());
    }

    // ------------------------------------------------------------------
    // SOCKS5 greeting detection (unit-level: byte 5 noise classification)
    // ------------------------------------------------------------------

    @Test
    void socksGreetingBytesAreNoise() {
        byte[] greeting = {0x05, 0x02, 0x00, 0x02};
        assertTrue(NoiseFilter.isNoise(new String(greeting, StandardCharsets.ISO_8859_1)));
    }

    @Test
    void tlsDetector() {
        byte[] tls = {(byte) 0x16, 0x03, 0x01, 0x00, 0x50};
        assertTrue(NoiseFilter.looksLikeTls(tls));
        assertFalse(NoiseFilter.looksLikeTls(new byte[]{0x16, 0x02, 0x01, 0x00}));
    }
}

class GreetingLengthTest {
    @org.junit.jupiter.api.Test
    void mysqlGreetingPacketLengthIsConsistent() throws Exception {
        java.lang.reflect.Method m = MysqlHoney.class.getDeclaredMethod("buildGreeting");
        m.setAccessible(true);
        byte[] pkt = (byte[]) m.invoke(null);
        int declared = (pkt[0] & 0xFF) | ((pkt[1] & 0xFF) << 8) | ((pkt[2] & 0xFF) << 16);
        assertEquals(pkt.length - 4, declared, "greeting header length must match payload");
        assertEquals(0x0A, pkt[4], "protocol version 10");
        // server version NUL-terminated within payload
        String payload = new String(pkt, 5, declared - 1, StandardCharsets.UTF_8);
        assertTrue(payload.startsWith("8.0.36\u0000"));
    }
}
