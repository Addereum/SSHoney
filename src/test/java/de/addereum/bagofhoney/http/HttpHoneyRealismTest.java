package de.addereum.bagofhoney.http;

import de.addereum.bagofhoney.security.ConnectionGuard;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class HttpHoneyRealismTest {

    private final HttpHoney honey = new HttpHoney(null, new ConnectionGuard(10, 100));

    @Test
    void honeytokenRoutesReturnRealisticStatusAndContentTypes() {
        HttpHoney.Response env = honey.route("/.env", "GET");
        assertEquals(200, env.status);
        assertTrue(env.contentType.startsWith("text/plain"));
        assertTrue(env.body.contains("DB_PASSWORD="));

        HttpHoney.Response git = honey.route("/.git/config", "GET");
        assertEquals(200, git.status);
        assertTrue(git.body.contains("[remote \"origin\"]"));

        HttpHoney.Response wp = honey.route("/wp-config.php.bak", "GET");
        assertEquals(200, wp.status);
        assertTrue(wp.body.contains("DB_PASSWORD"));

        HttpHoney.Response act = honey.route("/actuator/env", "GET");
        assertEquals(200, act.status);
        assertTrue(act.contentType.startsWith("application/json"));

        HttpHoney.Response php = honey.route("/phpinfo.php", "GET");
        assertEquals(200, php.status);
        assertTrue(php.body.contains("PHP Version"));

        HttpHoney.Response robots = honey.route("/robots.txt", "GET");
        assertEquals(200, robots.status);
        assertTrue(robots.body.contains("Disallow: /.env"));
    }

    @Test
    void unknownPathReturnsReal404Status() {
        HttpHoney.Response nf = honey.route("/totally-random-nonexistent-path-999", "GET");
        assertEquals(404, nf.status);
    }
}
