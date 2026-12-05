package de.addereum.bagofhoney.security;

/**
 * Detects protocol-mismatch noise on line-oriented honeypots: TLS ClientHellos,
 * raw HTTP requests, SOCKS handshakes and other binary garbage that scanners
 * spray at open ports. Such lines are diverted to the payload tables instead
 * of polluting ssh_commands.
 */
public final class NoiseFilter {

    private NoiseFilter() {}

    /** true if the line is binary garbage or a foreign protocol (HTTP over raw port etc.). */
    public static boolean isNoise(String line) {
        if (line == null || line.isEmpty()) return false;
        int nonPrintable = 0;
        int len = Math.min(line.length(), 256);
        for (int i = 0; i < len; i++) {
            char c = line.charAt(i);
            if (c == '\t' || c == '\n' || c == '\r') continue;
            if (c < 32 || c > 126) nonPrintable++;
        }
        // more than 20% non-printable in the first 256 chars -> binary
        if (len > 8 && nonPrintable * 5 > len) return true;

        // HTTP request lines piped at raw ports
        String trimmed = line.trim();
        String upper = trimmed.toUpperCase();
        if (upper.startsWith("GET ") || upper.startsWith("POST ") || upper.startsWith("HEAD ")
                || upper.startsWith("PUT ") || upper.startsWith("OPTIONS ") || upper.startsWith("DELETE ")
                || upper.startsWith("CONNECT ") || upper.startsWith("TRACE ")) {
            if (upper.contains(" HTTP/")) return true;
        }
        // HTTP headers arriving as separate lines (scanner pipelines)
        if (upper.startsWith("USER-AGENT:") || upper.startsWith("ACCEPT") || upper.startsWith("HOST:")
                || upper.startsWith("CONTENT-") || upper.startsWith("CONNECTION:") || upper.startsWith("ACCEPT-ENCODING:")) {
            return true;
        }
        // SOCKS5 greeting (0x05 + nmethods)
        if (line.length() >= 3 && line.charAt(0) == 5) return true;
        return false;
    }

    /** true if the byte array starts like a TLS record (any TLS version). */
    public static boolean looksLikeTls(byte[] data) {
        return data != null && data.length > 3
                && (data[0] & 0xFF) == 0x16
                && (data[1] & 0xFF) == 0x03
                && (data[2] & 0xFF) >= 0x00 && (data[2] & 0xFF) <= 0x04;
    }
}
