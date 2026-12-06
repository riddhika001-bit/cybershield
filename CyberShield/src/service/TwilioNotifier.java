package service;

import model.ThreatAlert;
import model.ThreatLevel;
import web.JsonUtil;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Sends real-time SMS / WhatsApp security alerts via the Twilio REST API using JDK's built-in HttpClient.
 * Zero external dependencies; sends asynchronously on a daemon thread so login/HTTP latency is unaffected.
 */
public class TwilioNotifier {

    private static final int MAX_HISTORY = 50;
    private static final int MAX_BODY_CHARS = 480;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    @FunctionalInterface
    public interface Transport {
        /** Sends a message and returns the Twilio Message SID (or throws on error). */
        String send(Snapshot config, String body) throws Exception;
    }

    public record Snapshot(
            String accountSid,
            String authToken,
            String fromNumber,
            String toNumber,
            boolean enabled,
            ThreatLevel minLevel
    ) {
        public boolean isConfigured() {
            return !isBlank(accountSid) && !isBlank(authToken) && !isBlank(fromNumber) && !isBlank(toNumber);
        }

        public String channel() {
            return (fromNumber != null && fromNumber.toLowerCase().startsWith("whatsapp:"))
                    || (toNumber != null && toNumber.toLowerCase().startsWith("whatsapp:"))
                    ? "WhatsApp" : "SMS";
        }
    }

    public record DeliveryRecord(
            long timestamp,
            String time,
            String level,
            String subject,
            String to,
            String channel,
            String status,
            String detail
    ) {}

    private final Transport transport;
    private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "cybershield-twilio");
        t.setDaemon(true);
        return t;
    });
    private final List<DeliveryRecord> history = new ArrayList<>();

    private String accountSid = "";
    private String authToken = "";
    private String fromNumber = "";
    private String toNumber = "";
    private boolean enabled = false;
    private ThreatLevel minLevel = ThreatLevel.HIGH;

    public TwilioNotifier() {
        this(new HttpTwilioTransport());
    }

    public TwilioNotifier(Transport transport) {
        this.transport = transport;
    }

    /** Creates a notifier pre-populated from environment variables or a local .env file. */
    public static TwilioNotifier fromEnvironment() {
        TwilioNotifier notifier = new TwilioNotifier();
        Map<String, String> env = loadDotEnv();
        String sid = pick("TWILIO_ACCOUNT_SID", env);
        String token = pick("TWILIO_AUTH_TOKEN", env);
        String from = pick("TWILIO_FROM_NUMBER", env);
        String to = pick("TWILIO_TO_NUMBER", env);
        String minLvl = pick("TWILIO_MIN_LEVEL", env);
        String enabledRaw = pick("TWILIO_ENABLED", env);

        ThreatLevel level = ThreatLevel.HIGH;
        if (!isBlank(minLvl)) {
            try {
                level = ThreatLevel.valueOf(minLvl.trim().toUpperCase());
            } catch (IllegalArgumentException ignored) {
                // keep default HIGH
            }
        }

        boolean configured = !isBlank(sid) && !isBlank(token) && !isBlank(from) && !isBlank(to);
        boolean en = isBlank(enabledRaw) ? configured : Boolean.parseBoolean(enabledRaw.trim());
        notifier.configure(sid, token, from, to, en, level);
        return notifier;
    }

    public synchronized void configure(String accountSid, String authToken, String fromNumber,
                                       String toNumber, boolean enabled, ThreatLevel minLevel) {
        if (!isBlank(accountSid)) this.accountSid = accountSid.trim();
        if (!isBlank(authToken)) this.authToken = authToken.trim();
        if (fromNumber != null) this.fromNumber = fromNumber.trim();
        if (toNumber != null) this.toNumber = toNumber.trim();
        this.enabled = enabled;
        if (minLevel != null) this.minLevel = minLevel;
    }

    public synchronized Snapshot snapshot() {
        return new Snapshot(accountSid, authToken, fromNumber, toNumber, enabled, minLevel);
    }

    public synchronized String maskedAccountSid() {
        if (isBlank(accountSid)) return "";
        if (accountSid.length() <= 6) return "••••";
        return accountSid.substring(0, 2) + "••••" + accountSid.substring(accountSid.length() - 4);
    }

    public synchronized List<DeliveryRecord> getHistory() {
        return new ArrayList<>(history);
    }

    /** Asynchronously dispatches an SMS/WhatsApp alert if enabled, configured, and >= minLevel. */
    public void notifyAsync(ThreatAlert alert) {
        if (alert == null) return;
        Snapshot cfg = snapshot();
        if (!cfg.enabled() || !cfg.isConfigured()) return;
        if (alert.getLevel().compareTo(cfg.minLevel()) < 0) return;

        String body = formatAlertBody(alert);
        executor.submit(() -> dispatch(cfg, alert.getLevel().name(), alert.getSubject(), body));
    }

    /** Sends an immediate synchronous test message and returns the delivery result. */
    public DeliveryRecord sendTestAlert() {
        Snapshot cfg = snapshot();
        if (!cfg.isConfigured()) {
            DeliveryRecord rec = new DeliveryRecord(
                    System.currentTimeMillis(),
                    TIME_FMT.format(Instant.now()),
                    "TEST",
                    "Test Notification",
                    cfg.toNumber(),
                    cfg.channel(),
                    "FAILED",
                    "Twilio credentials incomplete (Account SID, Auth Token, From, and To are required)."
            );
            recordHistory(rec);
            return rec;
        }
        String body = "[CyberShield TEST] Twilio integration is active! Security alerts >= "
                + cfg.minLevel().name() + " will be delivered to this number.";
        return dispatch(cfg, "TEST", "Test Notification", body);
    }

    public static String formatAlertBody(ThreatAlert alert) {
        String raw = "[CyberShield " + alert.getLevel() + "] "
                + alert.getType().getLabel()
                + " | " + alert.getSubject()
                + " | Risk: " + alert.getRiskScore() + "/100"
                + " | Action: " + alert.getAction()
                + " | " + alert.getExplanation();
        if (raw.length() <= MAX_BODY_CHARS) return raw;
        return raw.substring(0, MAX_BODY_CHARS - 3) + "...";
    }

    private DeliveryRecord dispatch(Snapshot cfg, String level, String subject, String body) {
        long now = System.currentTimeMillis();
        String time = TIME_FMT.format(Instant.ofEpochMilli(now));
        try {
            String sid = transport.send(cfg, body);
            DeliveryRecord rec = new DeliveryRecord(now, time, level, subject,
                    cfg.toNumber(), cfg.channel(), "SENT", "SID: " + sid);
            recordHistory(rec);
            return rec;
        } catch (Exception e) {
            DeliveryRecord rec = new DeliveryRecord(now, time, level, subject,
                    cfg.toNumber(), cfg.channel(), "FAILED", e.getMessage());
            recordHistory(rec);
            return rec;
        }
    }

    private synchronized void recordHistory(DeliveryRecord rec) {
        history.add(0, rec);
        if (history.size() > MAX_HISTORY) {
            history.remove(history.size() - 1);
        }
    }

    private static String pick(String key, Map<String, String> dotEnv) {
        String val = System.getenv(key);
        if (!isBlank(val)) return val;
        return dotEnv.getOrDefault(key, "");
    }

    private static Map<String, String> loadDotEnv() {
        Map<String, String> map = new LinkedHashMap<>();
        Path[] candidates = {
                Paths.get(".env"),
                Paths.get(".env.local"),
                Paths.get("CyberShield", ".env"),
                Paths.get("..", ".env")
        };
        for (Path p : candidates) {
            if (!Files.isRegularFile(p)) continue;
            try {
                for (String line : Files.readAllLines(p, StandardCharsets.UTF_8)) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
                    int eq = trimmed.indexOf('=');
                    if (eq <= 0) continue;
                    String k = trimmed.substring(0, eq).trim();
                    String v = trimmed.substring(eq + 1).trim();
                    if ((v.startsWith("\"") && v.endsWith("\"")) || (v.startsWith("'") && v.endsWith("'"))) {
                        if (v.length() >= 2) v = v.substring(1, v.length() - 1);
                    }
                    map.putIfAbsent(k, v);
                }
            } catch (IOException ignored) {
                // ignore unreadable env file
            }
        }
        return map;
    }

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }

    /** Real HTTP transport calling Twilio's Messages REST endpoint. */
    private static final class HttpTwilioTransport implements Transport {
        private final HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();

        @Override
        public String send(Snapshot cfg, String body) throws Exception {
            String url = "https://api.twilio.com/2010-04-01/Accounts/"
                    + URLEncoder.encode(cfg.accountSid(), StandardCharsets.UTF_8)
                    + "/Messages.json";

            String form = "To=" + URLEncoder.encode(cfg.toNumber(), StandardCharsets.UTF_8)
                    + "&From=" + URLEncoder.encode(cfg.fromNumber(), StandardCharsets.UTF_8)
                    + "&Body=" + URLEncoder.encode(body, StandardCharsets.UTF_8);

            String basic = Base64.getEncoder().encodeToString(
                    (cfg.accountSid() + ":" + cfg.authToken()).getBytes(StandardCharsets.UTF_8));

            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(10))
                    .header("Authorization", "Basic " + basic)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form))
                    .build();

            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            Map<String, Object> parsed = Map.of();
            try {
                parsed = JsonUtil.parseObject(resp.body());
            } catch (Exception ignored) {
                // fallback if non-JSON error body
            }

            if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                String sid = JsonUtil.str(parsed, "sid");
                return sid.isEmpty() ? "HTTP_" + resp.statusCode() : sid;
            }
            String errMsg = JsonUtil.str(parsed, "message");
            if (errMsg.isEmpty()) errMsg = "Twilio API HTTP " + resp.statusCode();
            throw new IOException(errMsg);
        }
    }
}
