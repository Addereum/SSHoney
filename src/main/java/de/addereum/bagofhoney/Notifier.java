package de.addereum.bagofhoney;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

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

public class Notifier {
    private static final Logger log = LoggerFactory.getLogger(Notifier.class);
    private final String webhookUrl;
    private final boolean enabled;
    private final List<String> pendingAlerts = new ArrayList<>();
    private final Lock lock = new ReentrantLock();
    private final ScheduledExecutorService scheduler;
    private final HttpClient httpClient;

    public Notifier() {
        this.webhookUrl = System.getenv("HONEY_WEBHOOK_URL");
        this.enabled = "true".equalsIgnoreCase(System.getenv("HONEY_WEBHOOK_ENABLE")) && webhookUrl != null && !webhookUrl.isEmpty();
        
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
                
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "Notifier-Batcher");
            t.setDaemon(true);
            return t;
        });
        
        if (enabled) {
            log.info("Webhook notifications enabled, batching every 3 minutes.");
            scheduler.scheduleAtFixedRate(this::flush, 3, 3, TimeUnit.MINUTES);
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
            StringBuilder content = new StringBuilder("🍯 **BagOfHoney Alerts**\\n");
            for (String alert : toSend) {
                content.append("- ").append(alert).append("\\n");
            }

            // Proper JSON escaping for Discord
            String escapedContent = content.toString()
                .replace("\\\\", "\\\\\\\\")
                .replace("\"", "\\\\\"")
                .replace("\r", "");
                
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

    public void stop() {
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }
}
