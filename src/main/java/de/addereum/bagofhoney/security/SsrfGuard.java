package de.addereum.bagofhoney.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Arrays;

/**
 * Guards the malware fetcher against SSRF: attacker-supplied URLs must never
 * be allowed to reach internal networks, loopback, link-local (cloud metadata:
 * 169.254.169.254), or other non-public targets.
 */
public final class SsrfGuard {

    private static final Logger log = LoggerFactory.getLogger(SsrfGuard.class);

    private SsrfGuard() {}

    /** Result of a URL safety check. */
    public record Check(boolean allowed, String reason) {}

    /**
     * Validates that the given URL points at a publicly routable host.
     * Resolves DNS and checks EVERY resolved address, not just the first one.
     */
    public static Check checkUrl(String url) {
        if (url == null || url.isBlank()) {
            return new Check(false, "empty url");
        }
        URI uri;
        try {
            uri = URI.create(url.trim());
        } catch (Exception e) {
            return new Check(false, "unparseable url");
        }

        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        if (!scheme.equals("http") && !scheme.equals("https")) {
            return new Check(false, "scheme not http(s)");
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return new Check(false, "no host");
        }
        int port = uri.getPort();
        if (port != -1 && (port < 1 || port > 65535)) {
            return new Check(false, "invalid port");
        }

        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            return new Check(false, "dns resolution failed");
        }
        if (addresses.length == 0) {
            return new Check(false, "no addresses resolved");
        }

        for (InetAddress addr : addresses) {
            if (isBlocked(addr)) {
                log.warn("SSRF guard: {} resolves to blocked address {}", url, addr.getHostAddress());
                return new Check(false, "resolves to internal/blocked address " + addr.getHostAddress());
            }
        }
        return new Check(true, null);
    }

    /** True if the address must never be fetched by the honeypot. */
    public static boolean isBlocked(InetAddress addr) {
        if (addr.isAnyLocalAddress()          // 0.0.0.0 / ::
                || addr.isLoopbackAddress()   // 127.0.0.0/8, ::1
                || addr.isLinkLocalAddress()  // 169.254.0.0/16 (cloud metadata!), fe80::/10
                || addr.isSiteLocalAddress()  // RFC1918: 10/8, 172.16/12, 192.168/16
                || addr.isMulticastAddress()) {
            return true;
        }

        byte[] b = addr.getAddress();
        if (b.length == 16) {
            // IPv6 unique-local fc00::/7
            if ((b[0] & 0xFE) == 0xFC) return true;
            // IPv4-mapped (::ffff:10.0.0.1 etc.) -> check embedded v4
            boolean v4mapped = true;
            for (int i = 0; i < 10; i++) { if (b[i] != 0) { v4mapped = false; break; } }
            if (v4mapped && b[10] == (byte) 0xFF && b[11] == (byte) 0xFF) {
                return isBlockedV4(b[12], b[13], b[14], b[15]);
            }
        }
        if (b.length == 4) {
            return isBlockedV4(b[0], b[1], b[2], b[3]);
        }
        return false;
    }

    private static boolean isBlockedV4(byte a, byte b, byte c, byte d) {
        int o1 = a & 0xFF, o2 = b & 0xFF;

        if (o1 == 10) return true;                                   // 10/8
        if (o1 == 172 && o2 >= 16 && o2 <= 31) return true;          // 172.16/12
        if (o1 == 192 && o2 == 168) return true;                     // 192.168/16
        if (o1 == 127) return true;                                  // loopback (belt & braces)
        if (o1 == 169 && o2 == 254) return true;                     // link-local / metadata
        if (o1 == 100 && o2 >= 64 && o2 <= 127) return true;         // 100.64/10 CGNAT
        if (o1 == 192 && o2 == 0 && (c & 0xFF) == 2) return true;    // 192.0.2.0/24 TEST-NET
        if (o1 == 198 && (o2 & 0xFF) == 18) return true;             // benchmark 198.18/15
        if (o1 == 198 && o2 == 51 && (c & 0xFF) == 100) return true; // 198.51.100.0/24 TEST-NET
        if (o1 == 203 && o2 == 0 && (c & 0xFF) == 113) return true;  // 203.0.113.0/24 TEST-NET
        if (o1 == 224) return true;                                  // multicast 224/4
        if (o1 >= 240) return true;                                  // reserved 240/4 + broadcast
        if (o1 == 0) return true;                                    // 0/8 "this network"
        return false;
    }

    /** Convenience for logging: list resolved addresses. */
    public static String describeResolution(String host) {
        try {
            return Arrays.toString(InetAddress.getAllByName(host));
        } catch (Exception e) {
            return "(unresolvable)";
        }
    }
}
