package de.addereum.bagofhoney.security;

/**
 * Neutralises attacker-controlled text before it is written to log files,
 * the database or webhooks: control characters, ANSI escape sequences and
 * CRLF are the classic log-forging / terminal-injection vectors.
 */
public final class LogSanitizer {

    private LogSanitizer() {}

    /** Replace control chars (incl. CRLF and ESC) with a visible placeholder. */
    public static String clean(String in) {
        if (in == null || in.isEmpty()) return in == null ? "" : in;
        StringBuilder sb = null;
        for (int i = 0; i < in.length(); i++) {
            char c = in.charAt(i);
            boolean bad = c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F);
            if (bad) {
                if (sb == null) sb = new StringBuilder(in.substring(0, i));
                if (c == '\r') sb.append("\\r");
                else if (c == '\n') sb.append("\\n");
                else if (c == '\t') sb.append("\\t");
                else sb.append(String.format("\\x%02X", (int) c));
            } else if (sb != null) {
                sb.append(c);
            }
        }
        return sb == null ? in : sb.toString();
    }

    /** Truncate + sanitize in one step (for DB/log fields). */
    public static String cleanTruncate(String in, int maxLen) {
        String s = clean(in);
        if (s.length() > maxLen) s = s.substring(0, maxLen) + "...";
        return s;
    }
}
