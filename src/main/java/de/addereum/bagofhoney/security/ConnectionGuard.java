package de.addereum.bagofhoney.security;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Limits concurrent connections per source IP and globally, so brute-force
 * storms or connection floods cannot exhaust honeypot memory/threads.
 */
public final class ConnectionGuard {

    private final int maxPerIp;
    private final int maxTotal;
    private final AtomicInteger total = new AtomicInteger();
    private final Map<String, AtomicInteger> perIp = new ConcurrentHashMap<>();

    public ConnectionGuard(int maxPerIp, int maxTotal) {
        this.maxPerIp = maxPerIp;
        this.maxTotal = maxTotal;
    }

    public static ConnectionGuard fromEnv(String perIpEnv, String totalEnv, int defPerIp, int defTotal) {
        int perIp = envInt(perIpEnv, defPerIp);
        int tot = envInt(totalEnv, defTotal);
        return new ConnectionGuard(perIp, tot);
    }

    private static int envInt(String name, int def) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) return def;
        try {
            int n = Integer.parseInt(v.trim());
            return n > 0 ? n : def;
        } catch (NumberFormatException e) {
            return def;
        }
    }

    /** Try to register a connection. Returns false when the limit is hit. */
    public boolean tryAcquire(String ip) {
        if (ip == null || ip.isBlank()) return false;
        while (true) {
            int cur = total.get();
            if (cur >= maxTotal) return false;
            if (total.compareAndSet(cur, cur + 1)) break;
        }
        AtomicInteger count = perIp.computeIfAbsent(ip, k -> new AtomicInteger());
        while (true) {
            int cur = count.get();
            if (cur >= maxPerIp) {
                total.decrementAndGet();
                return false;
            }
            if (count.compareAndSet(cur, cur + 1)) return true;
        }
    }

    /** Release a previously acquired connection. */
    public void release(String ip) {
        if (ip == null || ip.isBlank()) return;
        total.decrementAndGet();
        AtomicInteger count = perIp.get(ip);
        if (count != null) count.decrementAndGet();
    }

    public int currentTotal() { return total.get(); }
    public int currentPerIp(String ip) {
        AtomicInteger c = perIp.get(ip);
        return c == null ? 0 : c.get();
    }
}
