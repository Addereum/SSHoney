package de.addereum.bagofhoney;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class Notifier {
    private static final Logger log = LoggerFactory.getLogger(Notifier.class);
    private final String webhookUrl;
    private final boolean enabled;
    private final boolean telegram;
    private final String telegramChatId;
    private final List<String> pendingAlerts = new ArrayList<>();
    private final Lock lock = new ReentrantLock();
    private final ScheduledExecutorService scheduler;
    private final HttpClient httpClient;

    public Notifier() {
        this.webhookUrl = System.getenv("HONEY_WEBHOOK_URL");
        this.enabled = "true".equalsIgnoreCase(System.getenv("HONEY_WEBHOOK_ENABLE")) && webhookUrl != null && !webhookUrl.isEmpty();
        // Telegram mode: same webhook env, but points at api.telegram.org -> send chat messages
        this.telegram = enabled && webhookUrl.contains("api.telegram.org");
        this.telegramChatId = System.getenv("HONEY_TELEGRAM_CHAT_ID");

        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();

        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "Notifier-Batcher");
            t.setDaemon(true);
            return t;
        });

        if (enabled) {
            // Holt die Minuten aus der ENV, Standard ist 15
            long batchMinutes = 15;
            String envMinutes = System.getenv("HONEY_WEBHOOK_BATCH_MINUTES");
            if (envMinutes != null && !envMinutes.isEmpty()) {
                try {
                    batchMinutes = Long.parseLong(envMinutes);
                    if (batchMinutes <= 0) {
                        log.warn("HONEY_WEBHOOK_BATCH_MINUTES must be greater than 0. Falling back to 15 minutes.");
                        batchMinutes = 15;
                    }
                } catch (NumberFormatException e) {
                    log.warn("Invalid value for HONEY_WEBHOOK_BATCH_MINUTES: '{}'. Falling back to 15 minutes.", envMinutes);
                }
            }

            log.info("Webhook notifications enabled, batching every {} minutes.", batchMinutes);
            scheduler.scheduleAtFixedRate(this::flush, batchMinutes, batchMinutes, TimeUnit.MINUTES);
        }
    }

    public void addAlert(String alert) {
        if (!enabled) return;
        lock.lock();
        try {
            pendingAlerts.add(alert);
            if (pendingAlerts.size() >= 50) {
                // Flush early if too many alerts
                scheduler.submit(this::flush);
            }
        } finally {
            lock.unlock();
        }
    }

    private void flush() {
        List<String> toSend;
        lock.lock();
        try {
            if (pendingAlerts.isEmpty()) return;
            toSend = new ArrayList<>(pendingAlerts);
            pendingAlerts.clear();
        } finally {
            lock.unlock();
        }

        try {
            StringBuilder content = new StringBuilder("🍯 **BagOfHoney Alerts**\n");
            for (String alert : toSend) {
                content.append("- ").append(alert).append("\n");
            }

            // Telegram: POST {chat_id, text} instead of Discord {content}
            if (telegram) {
                if (telegramChatId == null || telegramChatId.isBlank()) {
                    log.error("Telegram webhook detected but HONEY_TELEGRAM_CHAT_ID is not set - dropping {} alert(s).", toSend.size());
                    return;
                }
                String escaped = escapeHtml(content.toString());
                String json = "{\"chat_id\": \"" + escapeJson(telegramChatId) + "\", \"text\": \"" + escaped + "\", \"parse_mode\": \"HTML\"}";
                HttpRequest request = HttpRequest.newBuilder()
                        .uri(URI.create(webhookUrl))
                        .timeout(Duration.ofSeconds(10))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(json))
                        .build();
                HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() >= 400) {
                    log.error("Telegram send failed (HTTP {}): {}", response.statusCode(), response.body());
                }
                return;
            }

            // Sicher maskieren statt manueller String-Verkettung
            String escapedContent = escapeJson(content.toString());
            String json = "{\"content\": \"" + escapedContent + "\"}";

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(webhookUrl))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() >= 400) {
                log.error("Discord Webhook failed (HTTP {}): {}", response.statusCode(), response.body());
            }
        } catch (Exception e) {
            log.error("Failed to send webhook notification: {}", e.getMessage());
        }
    }

    // Robuster JSON-Escaper nach RFC-8259 Standard
    private String escapeJson(String input) {
        if (input == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < input.length(); i++) {
            char ch = input.charAt(i);
            switch (ch) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    // Kontrollzeichen maskieren
                    if (ch <= '\u001F' || (ch >= '\u007F' && ch <= '\u009F') || (ch >= '\u2000' && ch <= '\u20FF')) {
                        String ss = Integer.toHexString(ch);
                        sb.append("\\u");
                        sb.append("0".repeat(4 - ss.length()));
                        sb.append(ss.toUpperCase());
                    } else {
                        sb.append(ch);
                    }
            }
        }
        return sb.toString();
    }

    // HTML-Escaping fuer Telegram parse_mode=HTML
    private String escapeHtml(String input) {
        if (input == null) return "";
        StringBuilder sb = new StringBuilder();
        for (char ch : input.toCharArray()) {
            switch (ch) {
                case '<':  sb.append("&lt;"); break;
                case '>':  sb.append("&gt;"); break;
                case '&':  sb.append("&amp;"); break;
                default:   sb.append(ch);
            }
        }
        // Discord-Markdown-Cues entfernen, damit sie in Telegram nicht als Text landen
        String out = sb.toString().replace("**", "");
        return escapeJson(out);
    }

    public void stop() {
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }
}
