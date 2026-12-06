package service;

import model.ThreatAlert;
import model.ThreatLevel;
import web.JsonUtil;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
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
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Sends real-time SMS / WhatsApp security alerts via the Twilio REST API using JDK's built-in HttpClient.
 * Works out of the box in Sandbox Preview mode (no manual key setup required) and switches automatically
 * to Live Twilio mode when credentials are provided via environment variables or saved locally.
 */
public class TwilioNotifier {

    private static final int MAX_HISTORY = 50;
    private static final int MAX_BODY_CHARS = 480;
    private static final String LOCAL_PROPS_NAME = "twilio.local.properties";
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

        public boolean hasProviderKeys() {
            return !isBlank(accountSid) && !isBlank(authToken) && !isBlank(fromNumber);
        }

        public String mode() {
            return isConfigured() ? "LIVE" : "PREVIEW";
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
            String status,      // SENT, SIMULATED, or FAILED
            String detail,
            String body
    ) {}

    private final Transport transport;
    private final boolean persistLocal;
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
    private boolean enabled = true;
    private ThreatLevel minLevel = ThreatLevel.HIGH;

    public TwilioNotifier() {
        this(new HttpTwilioTransport(), false);
    }

    private TwilioNotifier(Transport transport, boolean persistLocal) {
        this.transport = transport;
        this.persistLocal = persistLocal;
    }

    public TwilioNotifier(Transport transport) {
        this(transport, false);
    }

    /** Creates a notifier pre-populated from environment variables, .env, or gitignored local properties. */
    public static TwilioNotifier fromEnvironment() {
        TwilioNotifier notifier = new TwilioNotifier(new HttpTwilioTransport(), true);
        Map<String, String> env = loadDotEnvAndProps();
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

        boolean en = isBlank(enabledRaw) ? true : Boolean.parseBoolean(enabledRaw.trim());
        notifier.applyConfig(sid, token, from, to, en, level, false);
        return notifier;
    }

    public synchronized void configure(String accountSid, String authToken, String fromNumber,
                                       String toNumber, boolean enabled, ThreatLevel minLevel) {
        applyConfig(accountSid, authToken, fromNumber, toNumber, enabled, minLevel, persistLocal);
    }

    private void applyConfig(String accountSid, String authToken, String fromNumber,
                             String toNumber, boolean enabled, ThreatLevel minLevel, boolean saveToDisk) {
        if (!isBlank(accountSid)) this.accountSid = accountSid.trim();
        if (!isBlank(authToken)) this.authToken = authToken.trim();
        if (fromNumber != null) this.fromNumber = fromNumber.trim();
        if (toNumber != null) this.toNumber = toNumber.trim();
        this.enabled = enabled;
        if (minLevel != null) this.minLevel = minLevel;
        if (saveToDisk) saveLocalProps();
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

    /** Asynchronously dispatches an SMS/WhatsApp alert (live Twilio or preview) if enabled and >= minLevel. */
    public void notifyAsync(ThreatAlert alert) {
        notifyAsync(alert, null);
    }

    /** Asynchronously dispatches an alert, optionally targeting a website owner's alert phone number. */
    public void notifyAsync(ThreatAlert alert, String overrideToNumber) {
        if (alert == null) return;
        Snapshot base = snapshot();
        if (!base.enabled()) return;
        if (alert.getLevel().compareTo(base.minLevel()) < 0) return;

        String targetTo = !isBlank(overrideToNumber) ? overrideToNumber.trim() : base.toNumber();
        Snapshot effective = new Snapshot(
                base.accountSid(), base.authToken(), base.fromNumber(), targetTo, base.enabled(), base.minLevel());
        String body = formatAlertBody(alert);
        executor.submit(() -> dispatch(effective, alert.getLevel().name(), alert.getSubject(), body));
    }

    /** Sends an immediate synchronous test alert (uses Live Twilio if configured, otherwise Sandbox Preview). */
    public DeliveryRecord sendTestAlert() {
        Snapshot cfg = snapshot();
        String body = "[CyberShield TEST] Security alerts >= "
                + cfg.minLevel().name()
                + " will be dispatched automatically whenever threats are detected.";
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
        String recipient = isBlank(cfg.toNumber()) ? "Admin Preview" : cfg.toNumber();

        if (!cfg.isConfigured()) {
            DeliveryRecord rec = new DeliveryRecord(
                    now, time, level, subject, recipient, cfg.channel(), "SIMULATED",
                    "Preview mode (connect Twilio keys once to send to real phone)", body);
            recordHistory(rec);
            return rec;
        }

        try {
            String sid = transport.send(cfg, body);
            DeliveryRecord rec = new DeliveryRecord(now, time, level, subject,
                    recipient, cfg.channel(), "SENT", "SID: " + sid, body);
            recordHistory(rec);
            return rec;
        } catch (Exception e) {
            DeliveryRecord rec = new DeliveryRecord(now, time, level, subject,
                    recipient, cfg.channel(), "FAILED", e.getMessage(), body);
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

    private void saveLocalProps() {
        Path target = resolveLocalPropsPath();
        Properties props = new Properties();
        props.setProperty("TWILIO_ACCOUNT_SID", accountSid);
        props.setProperty("TWILIO_AUTH_TOKEN", authToken);
        props.setProperty("TWILIO_FROM_NUMBER", fromNumber);
        props.setProperty("TWILIO_TO_NUMBER", toNumber);
        props.setProperty("TWILIO_MIN_LEVEL", minLevel.name());
        props.setProperty("TWILIO_ENABLED", String.valueOf(enabled));
        try (OutputStream os = Files.newOutputStream(target)) {
            props.store(os, "CyberShield local Twilio config (gitignored)");
        } catch (IOException ignored) {
            // keep in-memory config even if filesystem is read-only
        }
    }

    private static Path resolveLocalPropsPath() {
        if (Files.isDirectory(Paths.get("CyberShield"))) {
            return Paths.get("CyberShield", LOCAL_PROPS_NAME);
        }
        return Paths.get(LOCAL_PROPS_NAME);
    }

    private static String pick(String key, Map<String, String> dotEnv) {
        String val = System.getenv(key);
        if (!isBlank(val)) return val;
        return dotEnv.getOrDefault(key, "");
    }

    private static Map<String, String> loadDotEnvAndProps() {
        Map<String, String> map = new LinkedHashMap<>();
        Path[] propCandidates = {
                Paths.get(LOCAL_PROPS_NAME),
                Paths.get("CyberShield", LOCAL_PROPS_NAME),
                Paths.get("..", LOCAL_PROPS_NAME)
        };
        for (Path p : propCandidates) {
            if (!Files.isRegularFile(p)) continue;
            Properties props = new Properties();
            try (InputStream is = Files.newInputStream(p)) {
                props.load(is);
                for (String k : props.stringPropertyNames()) {
                    map.putIfAbsent(k, props.getProperty(k, ""));
                }
            } catch (IOException ignored) {
                // ignore unreadable props
            }
        }

        Path[] envCandidates = {
                Paths.get(".env"),
                Paths.get(".env.local"),
                Paths.get("CyberShield", ".env"),
                Paths.get("..", ".env")
        };
        for (Path p : envCandidates) {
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
