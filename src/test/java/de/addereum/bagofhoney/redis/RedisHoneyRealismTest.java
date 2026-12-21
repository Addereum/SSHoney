package de.addereum.bagofhoney.redis;

import de.addereum.bagofhoney.security.ConnectionGuard;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class RedisHoneyRealismTest {

    private final RedisHoney honey = new RedisHoney(null, new ConnectionGuard(10, 100));

    private String run(RedisHoney.SessionState state, String... parts) {
        List<String> cmd = Arrays.asList(parts);
        return honey.respond(parts[0].toUpperCase(), cmd, "203.0.113.10", 55555, state);
    }

    @Test
    void infoSectionsIncludeReplicationMemoryServer() {
        RedisHoney.SessionState st = new RedisHoney.SessionState();
        assertTrue(run(st, "INFO", "replication").contains("role:master"));
        assertTrue(run(st, "INFO", "memory").contains("used_memory_human"));
        assertTrue(run(st, "INFO", "server").contains("redis_version:7.2.4"));
        assertTrue(run(st, "INFO").contains("# Replication"));
    }

    @Test
    void scanAndKeysReturnHoneytokensAndTerminateCursor() {
        RedisHoney.SessionState st = new RedisHoney.SessionState();
        String scan = run(st, "SCAN", "0", "COUNT", "100");
        assertTrue(scan.startsWith("*2\r\n$1\r\n0\r\n"), "cursor should be 0: " + scan);
        assertTrue(scan.contains("session:admin:token"));

        String getVal = run(st, "GET", "session:admin:token");
        assertTrue(getVal.contains("eyJ"));
        assertEquals("+string\r\n", run(st, "TYPE", "session:admin:token"));
    }

    @Test
    void configSetAndSaveCronOrSshKeyAttackFlow() {
        RedisHoney.SessionState st = new RedisHoney.SessionState();
        assertEquals("+OK\r\n", run(st, "CONFIG", "SET", "dir", "/root/.ssh"));
        assertTrue(run(st, "CONFIG", "GET", "dir").contains("/root/.ssh"));
        assertEquals("+OK\r\n", run(st, "CONFIG", "SET", "dbfilename", "authorized_keys"));
        assertEquals("+OK\r\n", run(st, "SET", "crackit", "ssh-rsa AAAAB3..."));
        assertTrue(run(st, "GET", "crackit").contains("ssh-rsa AAAAB3..."));
        assertEquals("+OK\r\n", run(st, "SAVE"));
        assertEquals("+Background saving started\r\n", run(st, "BGSAVE"));

        // Edge case: CONFIG SET with missing value must not throw IndexOutOfBoundsException
        assertEquals("+OK\r\n", run(st, "CONFIG", "SET", "dir"));
    }

    @Test
    void helloHandshakeWorksForModernClients() {
        RedisHoney.SessionState st = new RedisHoney.SessionState();
        String hello = run(st, "HELLO", "2");
        assertTrue(hello.contains("redis"));
        assertTrue(hello.contains("7.2.4"));
    }
}
