package de.addereum.bagofhoney;

import de.addereum.bagofhoney.geoip.GeoIpUpdater;
import de.addereum.bagofhoney.metrics.Metrics;
import de.addereum.bagofhoney.redis.RedisHoney;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class NewFeaturesTest {

    // ------------------------------------------------------------------
    // RESP parser (Redis honeypot)
    // ------------------------------------------------------------------

    @Test
    void respArrayIsParsed() throws IOException {
        // redis-cli sends: *3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n
        String resp = "*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n";
        List<String> cmd = RedisHoney.readCommand(new ByteArrayInputStream(resp.getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of("SET", "foo", "bar"), cmd);
    }

    @Test
    void inlineCommandIsParsed() throws IOException {
        List<String> cmd = RedisHoney.readCommand(new ByteArrayInputStream("PING\r\n".getBytes(StandardCharsets.UTF_8)));
        assertEquals(List.of("PING"), cmd);
    }

    @Test
    void eofReturnsNullAndEmptyLineReturnsEmpty() throws IOException {
        assertNull(RedisHoney.readCommand(new ByteArrayInputStream(new byte[0])));
        assertTrue(RedisHoney.readCommand(new ByteArrayInputStream("\r\n".getBytes(StandardCharsets.UTF_8))).isEmpty());
    }

    @Test
    void oversizedBulkIsRejected() throws IOException {
        // announces a bulk length far above the 8192 limit
        String resp = "*2\r\n$99999\r\n";
        assertNull(RedisHoney.readCommand(new ByteArrayInputStream(resp.getBytes(StandardCharsets.UTF_8))));
    }

    // ------------------------------------------------------------------
    // Metrics labels
    // ------------------------------------------------------------------

    @Test
    void labeledCounterIsRenderedAsPrometheusSeries() {
        Metrics.inc("test_labeled_total", "protocol", "SSH");
        Metrics.inc("test_labeled_total", "protocol", "SSH");
        Metrics.inc("test_labeled_total", "protocol", "bad value!");
        String out = Metrics.render();
        assertTrue(out.contains("test_labeled_total{protocol=\"SSH\"} 2"));
        assertTrue(out.contains("test_labeled_total{protocol=\"bad_value_\"} 1"));
        // # TYPE must reference the base name, not the labeled series
        assertFalse(out.contains("# TYPE test_labeled_total{"));
    }

    // ------------------------------------------------------------------
    // GeoIpUpdater tar.gz extraction (minimal tar reader)
    // ------------------------------------------------------------------

    private static byte[] tarEntry(String name, byte[] content) {
        ByteArrayOutputStream tar = new ByteArrayOutputStream();
        byte[] header = new byte[512];
        byte[] nameBytes = name.getBytes(StandardCharsets.ISO_8859_1);
        System.arraycopy(nameBytes, 0, header, 0, nameBytes.length);
        String octal = String.format("%011o", (long) content.length) + "\0 ";
        System.arraycopy(octal.getBytes(StandardCharsets.ISO_8859_1), 0, header, 124, octal.length());
        header[156] = '0'; // regular file
        tar.writeBytes(header);
        tar.writeBytes(content);
        int padding = (512 - (content.length % 512)) % 512;
        tar.writeBytes(new byte[padding]);
        return tar.toByteArray();
    }

    private static byte[] gzip(byte[] data) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (java.util.zip.GZIPOutputStream gz = new java.util.zip.GZIPOutputStream(bos)) {
            gz.write(data);
        }
        return bos.toByteArray();
    }

    @Test
    void extractLargestMmdbPicksTheDatabaseFile() throws Exception {
        ByteArrayOutputStream tar = new ByteArrayOutputStream();
        tar.writeBytes(tarEntry("GeoLite2-City/License.txt", "license text".getBytes(StandardCharsets.UTF_8)));
        tar.writeBytes(tarEntry("GeoLite2-City/GeoLite2-City.mmdb", new byte[]{1, 2, 3, 4, 5}));
        tar.writeBytes(tarEntry("GeoLite2-City/small.mmdb", new byte[]{9}));
        tar.writeBytes(new byte[1024]); // end-of-archive marker
        byte[] tarBytes = tar.toByteArray();
        Path tgz = Files.createTempFile("geoip-test", ".tar.gz");
        Path out = Files.createTempFile("geoip-out", ".mmdb");
        try {
            Files.write(tgz, gzip(tarBytes));
            GeoIpUpdater.extractLargestMmdb(tgz.toFile(), out.toFile());
            assertArrayEquals(new byte[]{1, 2, 3, 4, 5}, Files.readAllBytes(out));
        } finally {
            Files.deleteIfExists(tgz);
            Files.deleteIfExists(out);
        }
    }

    @Test
    void extractLargestMmdbFailsWithoutMmdb() throws Exception {
        ByteArrayOutputStream tar = new ByteArrayOutputStream();
        tar.writeBytes(tarEntry("only/readme.txt", "no db here".getBytes(StandardCharsets.UTF_8)));
        tar.writeBytes(new byte[1024]); // end-of-archive marker
        byte[] tarBytes = tar.toByteArray();
        Path tgz = Files.createTempFile("geoip-test2", ".tar.gz");
        Path out = Files.createTempFile("geoip-out2", ".mmdb");
        try {
            Files.write(tgz, gzip(tarBytes));
            assertThrows(IOException.class, () -> GeoIpUpdater.extractLargestMmdb(tgz.toFile(), out.toFile()));
        } finally {
            Files.deleteIfExists(tgz);
            Files.deleteIfExists(out);
        }
    }
}
