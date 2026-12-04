package de.addereum.bagofhoney.geoip;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPInputStream;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Auto-downloads GeoLite2-City and GeoLite2-ASN databases from MaxMind when
 * MAXMIND_LICENSE_KEY is set, and refreshes them weekly.
 *
 * Files are written to /data/ (persistent volume). No new dependencies: the
 * .tar.gz is unpacked with GZIPInputStream + a minimal tar reader.
 */
public final class GeoIpUpdater {
    private static final Logger log = LoggerFactory.getLogger(GeoIpUpdater.class);
    private static final String DOWNLOAD_BASE = "https://download.maxmind.com/app/geoip_download";
    private static final long WEEK_MS = 7L * 24 * 60 * 60 * 1000;
    private static final long MIN_REFRESH_INTERVAL_MS = 6L * 60 * 60 * 1000; // don't hammer MaxMind

    private static final ScheduledExecutorService SCHEDULER =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "GeoIp-Updater");
                t.setDaemon(true);
                return t;
            });

    private static volatile long lastAttemptMs = 0;

    private GeoIpUpdater() {}

    /**
     * @param reload callback invoked after a successful download so the caller can reopen the readers
     * @param missing true if at least one database file is currently absent
     */
    public static void schedule(Runnable reload, boolean missing) {
        String key = System.getenv("MAXMIND_LICENSE_KEY");
        if (key == null || key.isBlank()) return;

        long initialDelay = missing ? 15 : WEEK_MS; // quick first fetch if files are missing
        log.info("GeoIP auto-download enabled (MAXMIND_LICENSE_KEY set), first attempt in {} min.",
                initialDelay / 60000);
        SCHEDULER.scheduleWithFixedDelay(() -> {
            try {
                if (refreshAll(key)) reload.run();
            } catch (Exception e) {
                log.warn("GeoIP update failed: {}", e.getMessage());
            }
        }, initialDelay, WEEK_MS, TimeUnit.MILLISECONDS);
    }

    /** Downloads both databases if stale. Returns true if at least one file was updated. */
    static boolean refreshAll(String key) throws Exception {
        long now = System.currentTimeMillis();
        if (now - lastAttemptMs < MIN_REFRESH_INTERVAL_MS) return false;
        lastAttemptMs = now;

        boolean updated = false;
        updated |= refreshOne(key, "GeoLite2-City");
        updated |= refreshOne(key, "GeoLite2-ASN");
        return updated;
    }

    private static boolean refreshOne(String key, String edition) throws Exception {
        File out = new File("/data/" + edition + ".mmdb");
        if (out.exists() && System.currentTimeMillis() - out.lastModified() < WEEK_MS) {
            return false; // still fresh
        }
        File tmp = File.createTempFile(edition + "-", ".mmdb.tmp", new File("/data"));
        try {
            downloadAndExtract(key, edition, tmp);
            Files.move(tmp.toPath(), out.toPath(),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            log.info("GeoIP database {} updated ({} KB).", edition, out.length() / 1024);
            return true;
        } finally {
            if (tmp.exists()) tmp.delete();
        }
    }

    private static void downloadAndExtract(String key, String edition, File outFile) throws Exception {
        String url = DOWNLOAD_BASE + "?edition_id=" + edition + "&license_key="
                + java.net.URLEncoder.encode(key, java.nio.charset.StandardCharsets.UTF_8)
                + "&suffix=tar.gz";
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofMinutes(5))
                .GET()
                .build();
        HttpResponse<byte[]> resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
        if (resp.statusCode() != 200) {
            throw new IOException("MaxMind download for " + edition + " failed: HTTP " + resp.statusCode());
        }
        File tgz = File.createTempFile(edition + "-", ".tar.gz", new File("/data"));
        try {
            Files.write(tgz.toPath(), resp.body());
            extractLargestMmdb(tgz, outFile);
        } finally {
            tgz.delete();
        }
    }

    /** Minimal tar.gz reader: finds the single largest .mmdb entry and writes it out. */
    public static void extractLargestMmdb(File tarGz, File outFile) throws IOException {
        try (InputStream raw = new FileInputStream(tarGz);
             GZIPInputStream gz = new GZIPInputStream(raw, 64 * 1024)) {
            byte[] header = new byte[512];
            String bestName = null;
            long bestSize = -1;
            long bestPos = -1;
            long pos = 0;

            while (true) {
                int read = readFully(gz, header);
                if (read < 512) break;
                pos += 512;
                String name = readString(header, 0, 100);
                if (name.isEmpty()) break; // end of archive
                long size = parseOctal(header, 124, 12);
                boolean isFile = (header[156] == 0 || header[156] == '0');
                if (isFile && name.endsWith(".mmdb") && size > bestSize) {
                    bestSize = size;
                    bestName = name;
                    bestPos = pos;
                }
                long skip = ((size + 511) / 512) * 512;
                if (skip > 0 && skipFully(gz, skip) < skip) break;
                pos += skip;
            }

            if (bestName == null) throw new IOException("No .mmdb found in archive");
            // Second pass: reopen to read the payload (streams are not seekable).
            try (InputStream raw2 = new FileInputStream(tarGz);
                 GZIPInputStream gz2 = new GZIPInputStream(raw2, 64 * 1024)) {
                skipFully(gz2, bestPos);
                try (OutputStream os = new FileOutputStream(outFile)) {
                    byte[] buf = new byte[64 * 1024];
                    long remaining = bestSize;
                    while (remaining > 0) {
                        int n = gz2.read(buf, 0, (int) Math.min(buf.length, remaining));
                        if (n < 0) break;
                        os.write(buf, 0, n);
                        remaining -= n;
                    }
                }
            }
        }
    }

    private static String readString(byte[] buf, int off, int len) {
        int end = off;
        while (end < off + len && buf[end] != 0) end++;
        return new String(buf, off, end - off, java.nio.charset.StandardCharsets.ISO_8859_1).trim();
    }

    private static long parseOctal(byte[] buf, int off, int len) {
        int i = off;
        while (i < off + len && (buf[i] == ' ' || buf[i] == 0)) i++;
        long val = 0;
        for (; i < off + len && buf[i] >= '0' && buf[i] <= '7'; i++) {
            val = val * 8 + (buf[i] - '0');
        }
        return val;
    }

    private static int readFully(InputStream in, byte[] buf) throws IOException {
        int total = 0;
        while (total < buf.length) {
            int n = in.read(buf, total, buf.length - total);
            if (n < 0) break;
            total += n;
        }
        return total;
    }

    private static long skipFully(InputStream in, long count) throws IOException {
        long remaining = count;
        byte[] buf = new byte[64 * 1024];
        while (remaining > 0) {
            long n = in.skip(remaining);
            if (n > 0) {
                remaining -= n;
            } else {
                int r = in.read(buf, 0, (int) Math.min(buf.length, remaining));
                if (r < 0) break;
                remaining -= r;
            }
        }
        return count - remaining;
    }
}
