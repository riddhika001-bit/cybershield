package service;

import model.ThreatAlert;
import model.ThreatLevel;
import web.JsonUtil;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Dispatches real-time JSON POST webhooks to an external endpoint (Slack, Discord, n8n, or custom backend)
 * whenever a ThreatAlert meets the configured severity threshold.
 */
public class WebhookNotifier {

    private static final int MAX_HISTORY = 50;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    @FunctionalInterface
    public interface Transport {
        int postJson(String url, String jsonBody) throws Exception;
    }

    public record DeliveryRecord(
            long timestamp,
            String time,
            String level,
            String subject,
            String url,
            String status,      // SENT or FAILED
            String detail
    ) {}

    public record Snapshot(String webhookUrl, boolean enabled, ThreatLevel minLevel) {
        public boolean isConfigured() {
            return webhookUrl != null && !webhookUrl.isBlank();
        }
    }

    private final Transport transport;
    private final Path configFile;
    private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "cybershield-webhook");
        t.setDaemon(true);
        return t;
    });
    private final List<DeliveryRecord> history = new ArrayList<>();
    private final List<Runnable> changeListeners = new ArrayList<>();

    private String webhookUrl = "";
    private boolean enabled = false;
    private ThreatLevel minLevel = ThreatLevel.MEDIUM;

    public WebhookNotifier() {
        this(new HttpWebhookTransport(), null);
    }

    public WebhookNotifier(Transport transport) {
        this(transport, null);
    }

    public WebhookNotifier(Path dataDir) {
        this(new HttpWebhookTransport(), dataDir);
    }

    public WebhookNotifier(Transport transport, Path dataDir) {
        this.transport = transport;
        this.configFile = dataDir == null ? null : dataDir.resolve("webhook.properties");
        loadFromDisk();
    }

    public void addChangeListener(Runnable r) {
        synchronized (changeListeners) {
            changeListeners.add(r);
        }
    }

    private void fireChanged() {
        List<Runnable> copy;
        synchronized (changeListeners) {
            copy = new ArrayList<>(changeListeners);
        }
        for (Runnable r : copy) r.run();
    }

    public synchronized void configure(String rawUrl, boolean enabled, ThreatLevel minLevel) {
        if (rawUrl != null && !rawUrl.isBlank()) {
            this.webhookUrl = WebsiteMonitorService.normalizeAndValidateUrl(rawUrl);
        } else if (rawUrl != null) {
            this.webhookUrl = "";
        }
        this.enabled = enabled;
        if (minLevel != null) this.minLevel = minLevel;
        saveToDisk();
        fireChanged();
    }

    public synchronized Snapshot snapshot() {
        return new Snapshot(webhookUrl, enabled, minLevel);
    }

    public synchronized List<DeliveryRecord> getHistory() {
        return new ArrayList<>(history);
    }

    public void notifyAsync(ThreatAlert alert) {
        notifyAsync(alert, null);
    }

    public void notifyAsync(ThreatAlert alert, String siteName) {
        if (alert == null) return;
        Snapshot cfg = snapshot();
        if (!cfg.enabled() || !cfg.isConfigured()) return;
        if (alert.getLevel().compareTo(cfg.minLevel()) < 0) return;

        String json = buildPayloadJson(alert, siteName);
        executor.submit(() -> dispatch(cfg.webhookUrl(), alert.getLevel().name(), alert.getSubject(), json));
    }

    public DeliveryRecord sendTestWebhook() {
        Snapshot cfg = snapshot();
        if (!cfg.isConfigured()) {
            DeliveryRecord rec = new DeliveryRecord(
                    System.currentTimeMillis(), TIME_FMT.format(Instant.now()), "TEST",
                    "Test Webhook", "", "FAILED", "Set a webhook URL (http:// or https://) first.");
            recordHistory(rec);
            fireChanged();
            return rec;
        }
        ThreatAlert sample = new ThreatAlert(
                System.currentTimeMillis(),
                model.ThreatType.BRUTE_FORCE,
                ThreatLevel.HIGH,
                "Test Webhook Verification",
                75,
                "Test alert triggered from CyberShield Webhook Center.",
                List.of("Verification event")
        );
        sample.setAction("Webhook connectivity verified");
        return dispatch(cfg.webhookUrl(), "TEST", "Test Webhook", buildPayloadJson(sample, "CyberShield"));
    }

    public static String buildPayloadJson(ThreatAlert alert, String siteName) {
        String source = (siteName == null || siteName.isBlank()) ? "CyberShield" : siteName;
        String text = "[CyberShield " + alert.getLevel() + "] " + alert.getType().getLabel()
                + " on " + alert.getSubject() + " (risk " + alert.getRiskScore() + "/100) — "
                + alert.getAction();
        return "{"
                + "\"event\":\"THREAT_ALERT\","
                + "\"source\":" + JsonUtil.escape(source) + ","
                + "\"text\":" + JsonUtil.escape(text) + ","
                + "\"content\":" + JsonUtil.escape(text) + ","
                + "\"timestamp\":" + alert.getTimestamp() + ","
                + "\"level\":" + JsonUtil.escape(alert.getLevel().name()) + ","
                + "\"type\":" + JsonUtil.escape(alert.getType().name()) + ","
                + "\"subject\":" + JsonUtil.escape(alert.getSubject()) + ","
                + "\"riskScore\":" + alert.getRiskScore() + ","
                + "\"explanation\":" + JsonUtil.escape(alert.getExplanation()) + ","
                + "\"action\":" + JsonUtil.escape(alert.getAction())
                + "}";
    }

    private DeliveryRecord dispatch(String url, String level, String subject, String json) {
        long now = System.currentTimeMillis();
        String time = TIME_FMT.format(Instant.ofEpochMilli(now));
        try {
            int code = transport.postJson(url, json);
            DeliveryRecord rec = new DeliveryRecord(now, time, level, subject, url, "SENT", "HTTP " + code);
            recordHistory(rec);
            fireChanged();
            return rec;
        } catch (Exception e) {
            DeliveryRecord rec = new DeliveryRecord(now, time, level, subject, url, "FAILED", e.getMessage());
            recordHistory(rec);
            fireChanged();
            return rec;
        }
    }

    private synchronized void recordHistory(DeliveryRecord rec) {
        history.add(0, rec);
        if (history.size() > MAX_HISTORY) history.remove(history.size() - 1);
    }

    private void loadFromDisk() {
        if (configFile == null || !Files.isRegularFile(configFile)) return;
        Properties props = new Properties();
        try (InputStream is = Files.newInputStream(configFile)) {
            props.load(is);
            this.webhookUrl = props.getProperty("webhookUrl", "");
            this.enabled = Boolean.parseBoolean(props.getProperty("enabled", "false"));
            this.minLevel = ThreatLevel.valueOf(props.getProperty("minLevel", "MEDIUM"));
        } catch (Exception ignored) {
            // keep defaults
        }
    }

    private void saveToDisk() {
        if (configFile == null) return;
        Properties props = new Properties();
        props.setProperty("webhookUrl", webhookUrl);
        props.setProperty("enabled", String.valueOf(enabled));
        props.setProperty("minLevel", minLevel.name());
        try {
            Path parent = configFile.getParent();
            if (parent != null) Files.createDirectories(parent);
            try (OutputStream os = Files.newOutputStream(configFile)) {
                props.store(os, "CyberShield outbound webhook configuration");
            }
        } catch (IOException ignored) {
            // keep in-memory state
        }
    }

    private static final class HttpWebhookTransport implements Transport {
        private final HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(6))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();

        @Override
        public int postJson(String url, String jsonBody) throws Exception {
            URI uri = URI.create(url);
            WebsiteMonitorService.verifyPublicHostDns(uri.getHost());
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(uri)
                    .timeout(Duration.ofSeconds(8))
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "CyberShield-Webhook/1.0")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<Void> resp = client.send(req, HttpResponse.BodyHandlers.discarding());
            if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                return resp.statusCode();
            }
            throw new IOException("Target returned HTTP " + resp.statusCode());
        }
    }
}
