package web;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import model.LoginEvent;
import model.LoginResult;
import model.ThreatAlert;
import model.ThreatLevel;
import model.TimelineEntry;
import service.AuthService;
import service.BlocklistService;
import service.DashboardAuthService;
import service.DataStore;
import service.SecurityConfig;
import service.TwilioNotifier;
import service.WebhookNotifier;
import service.WebsiteMonitorService;
import service.WebsiteMonitorService.MonitoredSite;
import service.WebsiteMonitorService.SiteFinding;
import simulation.AttackSimulator;
import simulation.AttackSimulator.Attempt;
import simulation.AttackSimulator.Scenario;

import java.awt.Desktop;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.BindException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Localhost HTTP server exposing CyberShield's AuthService and AttackSimulator
 * alongside a live web SOC dashboard.
 */
public class WebMain {

    private static final int DEFAULT_PORT = 8080;
    private static final int MAX_EVENTS_RETURNED = 100;
    private static final String SESSION_COOKIE = "CS_SESSION";
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    private final AuthService auth;
    private final DashboardAuthService dashboardAuth;
    private final AttackSimulator simulator = new AttackSimulator();
    private final TwilioNotifier twilio = TwilioNotifier.fromEnvironment();
    private final WebhookNotifier webhook;
    private final WebsiteMonitorService siteMonitor;
    private final Path webRoot;

    private static final class SseClient {
        final OutputStream os;
        final DashboardAuthService.Session session;
        final CountDownLatch closed = new CountDownLatch(1);

        SseClient(OutputStream os, DashboardAuthService.Session session) {
            this.os = os;
            this.session = session;
        }
    }

    private final List<SseClient> sseClients = new CopyOnWriteArrayList<>();
    private final AtomicBoolean sseDirty = new AtomicBoolean(false);
    private final ExecutorService sseDispatcher = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "cybershield-sse-push");
        t.setDaemon(true);
        return t;
    });
    private final ScheduledExecutorService sseHeartbeat = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "cybershield-sse-ping");
        t.setDaemon(true);
        return t;
    });

    public WebMain(Path webRoot) {
        this(webRoot, DataStore.resolveDefaultDataDir());
    }

    public WebMain(Path webRoot, Path dataDir) {
        this.webRoot = webRoot;
        this.auth = new AuthService(dataDir);
        this.dashboardAuth = new DashboardAuthService(dataDir);
        this.webhook = new WebhookNotifier(dataDir);
        this.siteMonitor = new WebsiteMonitorService(dataDir);

        this.auth.addAlertListener(twilio::notifyAsync);
        this.auth.addAlertListener(webhook::notifyAsync);
        this.auth.addChangeListener(this::triggerSseBroadcast);

        this.siteMonitor.addGlobalAlertListener((alert, phone) -> {
            twilio.notifyAsync(alert, phone);
            webhook.notifyAsync(alert, alert.getSubject());
        });
        this.siteMonitor.addChangeListener(this::triggerSseBroadcast);
        this.webhook.addChangeListener(this::triggerSseBroadcast);

        this.siteMonitor.startPeriodicMonitoring(60);
        this.sseHeartbeat.scheduleAtFixedRate(this::sendSseHeartbeats, 15, 15, TimeUnit.SECONDS);
    }

    public static void main(String[] args) throws IOException {
        int port = resolvePort(args);
        boolean openBrowser = hasFlag(args, "--open");
        Path webRoot = resolveWebRoot();
        WebMain app = new WebMain(webRoot);
        app.start(port, openBrowser);
    }

    public void start(int port, boolean openBrowser) throws IOException {
        HttpServer server;
        try {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        } catch (BindException e) {
            System.err.println("Port " + port + " is already in use. Set PORT=<number> or pass a free port.");
            throw e;
        }

        server.createContext("/api/auth/me", this::handleAuthMe);
        server.createContext("/api/auth/login", this::handleAuthLogin);
        server.createContext("/api/auth/register", this::handleAuthRegister);
        server.createContext("/api/auth/password", this::handleAuthPassword);
        server.createContext("/api/auth/logout", this::handleAuthLogout);
        server.createContext("/api/state", this::handleState);
        server.createContext("/api/stream", this::handleStream);
        server.createContext("/api/scenarios", this::handleScenarios);
        server.createContext("/api/login", this::handleLogin);
        server.createContext("/api/simulate/instant", this::handleSimulateInstant);
        server.createContext("/api/admin/unlock", this::handleUnlock);
        server.createContext("/api/admin/block", this::handleBlockIp);
        server.createContext("/api/admin/unblock", this::handleUnblockIp);
        server.createContext("/api/admin/config", this::handleConfig);
        server.createContext("/api/admin/twilio/config", this::handleTwilioConfig);
        server.createContext("/api/admin/twilio/test", this::handleTwilioTest);
        server.createContext("/api/admin/webhook/config", this::handleWebhookConfig);
        server.createContext("/api/admin/webhook/test", this::handleWebhookTest);
        server.createContext("/api/admin/reset", this::handleReset);
        server.createContext("/api/sites/add", this::handleSiteAdd);
        server.createContext("/api/sites/scan", this::handleSiteScan);
        server.createContext("/api/sites/toggle", this::handleSiteToggle);
        server.createContext("/api/sites/delete", this::handleSiteDelete);
        server.createContext("/api/sites/simulate", this::handleSiteSimulate);
        server.createContext("/api/sites/webhook-test", this::handleSiteWebhookTest);
        server.createContext("/api/sites/ingest", this::handleSiteIngest);
        server.createContext("/", this::handleStatic);

        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();

        String url = "http://localhost:" + port;
        System.out.println("====================================================");
        System.out.println("  CyberShield Localhost Dashboard is running!");
        System.out.println("  URL: " + url);
        System.out.println("  Web root: " + webRoot.toAbsolutePath());
        System.out.println("  Press Ctrl+C to stop.");
        System.out.println("====================================================");

        if (openBrowser && Desktop.isDesktopSupported()) {
            try {
                Desktop.getDesktop().browse(URI.create(url));
            } catch (Exception ignored) {
                // Ignore if headless or no browser available
            }
        }
    }

    // =====================================================================
    //  Dashboard Authentication Handlers
    // =====================================================================

    private void handleAuthMe(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "GET")) return;
        boolean demoMode = auth.getConfig().demoMode;
        DashboardAuthService.Session session = dashboardAuth.authenticate(extractSessionToken(ex), System.currentTimeMillis());
        if (session == null) {
            sendJson(ex, 200, "{\"authenticated\":false,\"demoMode\":" + demoMode + "}");
            return;
        }
        sendJson(ex, 200, "{\"authenticated\":true,\"demoMode\":" + demoMode + ",\"user\":{"
                + "\"username\":" + JsonUtil.escape(session.username()) + ","
                + "\"role\":" + JsonUtil.escape(session.role().name()) + "}}");
    }

    private void handleAuthLogin(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String clientIp = extractClientIp(ex);
        long now = System.currentTimeMillis();
        if (auth.isBlocked(clientIp)) {
            auth.recordExternalAttempt(JsonUtil.str(body, "username"), clientIp, false, now);
            sendJson(ex, 403, errorJson("Access denied: IP " + clientIp + " is blocked due to suspicious activity."));
            return;
        }

        String username = JsonUtil.str(body, "username");
        String password = JsonUtil.str(body, "password");
        DashboardAuthService.LoginOutcome out = dashboardAuth.login(username, password, now);
        auth.recordExternalAttempt(username, clientIp, out.ok(), now);

        if (!out.ok()) {
            sendJson(ex, 401, errorJson(out.message()));
            return;
        }
        DashboardAuthService.Session s = out.session();
        setSessionCookie(ex, s.token(), 12 * 60 * 60);
        sendJson(ex, 200, "{\"ok\":true,\"message\":" + JsonUtil.escape(out.message()) + ","
                + "\"user\":{\"username\":" + JsonUtil.escape(s.username()) + ",\"role\":" + JsonUtil.escape(s.role().name()) + "},"
                + "\"token\":" + JsonUtil.escape(s.token()) + "}");
    }

    private void handleAuthPassword(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        DashboardAuthService.Session session = requireSession(ex);
        if (session == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String currentPassword = JsonUtil.str(body, "currentPassword");
        String newPassword = JsonUtil.str(body, "newPassword");
        DashboardAuthService.PasswordChangeOutcome out =
                dashboardAuth.changePassword(session.username(), currentPassword, newPassword);
        sendJson(ex, out.ok() ? 200 : 400,
                "{\"ok\":" + out.ok() + ",\"message\":" + JsonUtil.escape(out.message()) + "}");
    }

    private void handleAuthRegister(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String username = JsonUtil.str(body, "username");
        String password = JsonUtil.str(body, "password");
        DashboardAuthService.RegisterOutcome reg = dashboardAuth.register(username, password);
        if (!reg.ok()) {
            sendJson(ex, 400, errorJson(reg.message()));
            return;
        }
        DashboardAuthService.LoginOutcome login = dashboardAuth.login(reg.user().username(), password, System.currentTimeMillis());
        if (login.ok()) {
            setSessionCookie(ex, login.session().token(), 12 * 60 * 60);
        }
        sendJson(ex, 201, "{\"ok\":true,\"message\":" + JsonUtil.escape(reg.message()) + ","
                + "\"user\":{\"username\":" + JsonUtil.escape(reg.user().username()) + ",\"role\":" + JsonUtil.escape(reg.user().role().name()) + "}}");
    }

    private void handleAuthLogout(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        dashboardAuth.logout(extractSessionToken(ex));
        setSessionCookie(ex, "", 0);
        sendJson(ex, 200, "{\"ok\":true,\"message\":\"Signed out.\"}");
    }

    // =====================================================================
    //  API Handlers (Authenticated)
    // =====================================================================

    private void handleState(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "GET")) return;
        DashboardAuthService.Session session = requireSession(ex);
        if (session == null) return;
        sendJson(ex, 200, buildStateJson(session));
    }

    /** Real-time Server-Sent Events stream pushing state immediately on every login/webhook/scan change. */
    private void handleStream(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "GET")) return;
        DashboardAuthService.Session session = requireSession(ex);
        if (session == null) return;

        ex.getResponseHeaders().set("Content-Type", "text/event-stream; charset=utf-8");
        ex.getResponseHeaders().set("Cache-Control", "no-cache");
        ex.getResponseHeaders().set("Connection", "keep-alive");
        ex.sendResponseHeaders(200, 0);

        OutputStream os = ex.getResponseBody();
        SseClient client = new SseClient(os, session);
        sseClients.add(client);
        try {
            writeSseFrame(client, "state", buildStateJson(session));
            client.closed.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException ignored) {
            // client disconnected
        } finally {
            sseClients.remove(client);
            client.closed.countDown();
            try { os.close(); } catch (IOException ignored) {}
        }
    }

    private void triggerSseBroadcast() {
        if (sseClients.isEmpty()) return;
        if (sseDirty.compareAndSet(false, true)) {
            sseDispatcher.submit(() -> {
                try {
                    Thread.sleep(35); // coalesce burst updates (e.g. multi-attempt attack)
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
                sseDirty.set(false);
                long now = System.currentTimeMillis();
                for (SseClient c : sseClients) {
                    if (dashboardAuth.authenticate(c.session.token(), now) == null) {
                        c.closed.countDown();
                        sseClients.remove(c);
                        continue;
                    }
                    try {
                        writeSseFrame(c, "state", buildStateJson(c.session));
                    } catch (IOException e) {
                        c.closed.countDown();
                        sseClients.remove(c);
                    }
                }
            });
        }
    }

    private void sendSseHeartbeats() {
        for (SseClient c : sseClients) {
            try {
                synchronized (c.os) {
                    c.os.write(": ping\n\n".getBytes(StandardCharsets.UTF_8));
                    c.os.flush();
                }
            } catch (IOException e) {
                c.closed.countDown();
                sseClients.remove(c);
            }
        }
    }

    private static void writeSseFrame(SseClient c, String event, String data) throws IOException {
        byte[] payload = ("event: " + event + "\ndata: " + data + "\n\n").getBytes(StandardCharsets.UTF_8);
        synchronized (c.os) {
            c.os.write(payload);
            c.os.flush();
        }
    }

    private void handleScenarios(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "GET")) return;
        if (requireSession(ex) == null) return;
        StringBuilder sb = new StringBuilder("[");
        Scenario[] values = Scenario.values();
        for (int i = 0; i < values.length; i++) {
            if (i > 0) sb.append(',');
            Scenario s = values[i];
            List<Attempt> attempts = simulator.buildScenario(s);
            sb.append('{')
              .append("\"id\":").append(JsonUtil.escape(s.name())).append(',')
              .append("\"label\":").append(JsonUtil.escape(s.toString())).append(',')
              .append("\"attempts\":[");
            for (int j = 0; j < attempts.size(); j++) {
                if (j > 0) sb.append(',');
                Attempt a = attempts.get(j);
                sb.append('{')
                  .append("\"username\":").append(JsonUtil.escape(a.username())).append(',')
                  .append("\"password\":").append(JsonUtil.escape(a.password())).append(',')
                  .append("\"ip\":").append(JsonUtil.escape(a.ip()))
                  .append('}');
            }
            sb.append("]}");
        }
        sb.append(']');
        sendJson(ex, 200, sb.toString());
    }

    private void handleLogin(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        if (!auth.getConfig().demoMode) {
            sendJson(ex, 400, errorJson("Enable Optional Demo Mode to run simulated login tests."));
            return;
        }
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String username = JsonUtil.str(body, "username").trim();
        String password = JsonUtil.str(body, "password");
        String ip = JsonUtil.str(body, "ip").trim();

        if (username.isEmpty() || password.isEmpty()) {
            sendJson(ex, 400, errorJson("Please enter both username and password."));
            return;
        }
        if (!BlocklistService.isValidIpv4(ip)) {
            sendJson(ex, 400, errorJson("'" + ip + "' is not a valid IPv4 address (e.g. 192.168.1.10)."));
            return;
        }

        LoginResult result = auth.attemptLogin(username, password, ip, System.currentTimeMillis());
        sendJson(ex, 200, loginResultJson(result));
    }

    private void handleSimulateInstant(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        if (!auth.getConfig().demoMode) {
            sendJson(ex, 400, errorJson("Enable Optional Demo Mode to run presentation attack simulations."));
            return;
        }
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String name = JsonUtil.str(body, "scenario").trim();
        Scenario scenario;
        try {
            scenario = Scenario.valueOf(name);
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, errorJson("Unknown scenario: " + name));
            return;
        }

        List<Attempt> attempts = simulator.buildScenario(scenario);
        long now = System.currentTimeMillis();
        long stepMs = 500L;
        long start = now - (attempts.size() * stepMs);
        List<LoginResult> results = simulator.runInstant(scenario, auth, start, stepMs);

        StringBuilder sb = new StringBuilder("{");
        sb.append("\"ok\":true,")
          .append("\"scenario\":").append(JsonUtil.escape(scenario.name())).append(',')
          .append("\"count\":").append(results.size()).append(',')
          .append("\"results\":[");
        for (int i = 0; i < results.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(loginResultJson(results.get(i)));
        }
        sb.append("]}");
        sendJson(ex, 200, sb.toString());
    }

    private void handleUnlock(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String username = JsonUtil.str(body, "username").trim().toLowerCase();
        boolean unlocked = auth.unlockAccount(username);
        String msg = unlocked ? "Unlocked '" + username + "'." : "'" + username + "' is not currently locked.";
        sendJson(ex, 200, "{\"ok\":" + unlocked + ",\"message\":" + JsonUtil.escape(msg) + "}");
    }

    private void handleBlockIp(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String ip = JsonUtil.str(body, "ip").trim();
        String reason = JsonUtil.str(body, "reason").trim();
        if (!BlocklistService.isValidIpv4(ip)) {
            sendJson(ex, 400, errorJson("'" + ip + "' is not a valid IPv4 address."));
            return;
        }
        if (reason.isEmpty()) reason = "Blocked by admin";
        boolean added = auth.blockIp(ip, reason);
        String msg = added ? "Blocked IP " + ip + "." : ip + " was already blocked.";
        sendJson(ex, 200, "{\"ok\":" + added + ",\"message\":" + JsonUtil.escape(msg) + "}");
    }

    private void handleUnblockIp(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String ip = JsonUtil.str(body, "ip").trim();
        boolean removed = auth.unblockIp(ip);
        String msg = removed ? "Unblocked IP " + ip + "." : "IP " + ip + " was not on the blocklist.";
        sendJson(ex, 200, "{\"ok\":" + removed + ",\"message\":" + JsonUtil.escape(msg) + "}");
    }

    private void handleConfig(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        synchronized (auth) {
            SecurityConfig cfg = auth.getConfig();
            Boolean autoLock = JsonUtil.bool(body, "autoLock");
            Boolean autoBlock = JsonUtil.bool(body, "autoBlock");
            Boolean demoMode = JsonUtil.bool(body, "demoMode");
            if (autoLock != null) cfg.autoLock = autoLock;
            if (autoBlock != null) cfg.autoBlock = autoBlock;
            if (demoMode != null) cfg.demoMode = demoMode;
            auth.saveConfig();
        }
        sendJson(ex, 200, "{\"ok\":true,\"demoMode\":" + auth.getConfig().demoMode + ",\"message\":\"Configuration updated.\"}");
    }

    private void handleReset(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        auth.reset();
        sendJson(ex, 200, "{\"ok\":true,\"message\":\"System reset complete.\"}");
    }

    private void handleTwilioConfig(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String sid = JsonUtil.str(body, "accountSid");
        String token = JsonUtil.str(body, "authToken");
        String from = JsonUtil.str(body, "fromNumber");
        String to = JsonUtil.str(body, "toNumber");
        Boolean enabled = JsonUtil.bool(body, "enabled");
        String minLevelRaw = JsonUtil.str(body, "minLevel").trim().toUpperCase();

        TwilioNotifier.Snapshot prev = twilio.snapshot();
        ThreatLevel minLevel = prev.minLevel();
        if (!minLevelRaw.isEmpty()) {
            try {
                minLevel = ThreatLevel.valueOf(minLevelRaw);
            } catch (IllegalArgumentException e) {
                sendJson(ex, 400, errorJson("Invalid ThreatLevel: " + minLevelRaw));
                return;
            }
        }

        twilio.configure(
                sid,
                token,
                body.containsKey("fromNumber") ? from : prev.fromNumber(),
                body.containsKey("toNumber") ? to : prev.toNumber(),
                enabled != null ? enabled : prev.enabled(),
                minLevel
        );
        TwilioNotifier.Snapshot updated = twilio.snapshot();
        String msg = updated.isConfigured()
                ? "Live Twilio enabled (" + updated.channel() + ", saved locally)."
                : "Alert preferences saved (running in Sandbox Preview mode until Twilio keys are connected).";
        sendJson(ex, 200, "{\"ok\":true,\"message\":" + JsonUtil.escape(msg) + "}");
    }

    private void handleTwilioTest(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        TwilioNotifier.DeliveryRecord rec = twilio.sendTestAlert();
        boolean ok = !"FAILED".equals(rec.status());
        String msg = switch (rec.status()) {
            case "SENT" -> "Live " + rec.channel() + " alert sent (" + rec.detail() + ").";
            case "SIMULATED" -> "Preview alert dispatched! Connect Twilio keys once to deliver to a real phone.";
            default -> "Twilio test failed: " + rec.detail();
        };
        sendJson(ex, ok ? 200 : 400,
                "{\"ok\":" + ok + ",\"message\":" + JsonUtil.escape(msg) + ",\"record\":" + deliveryRecordJson(rec) + "}");
    }

    private void handleWebhookConfig(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String url = JsonUtil.str(body, "webhookUrl");
        Boolean enabled = JsonUtil.bool(body, "enabled");
        String minLevelRaw = JsonUtil.str(body, "minLevel").trim().toUpperCase();
        WebhookNotifier.Snapshot prev = webhook.snapshot();
        ThreatLevel minLevel = prev.minLevel();
        if (!minLevelRaw.isEmpty()) {
            try {
                minLevel = ThreatLevel.valueOf(minLevelRaw);
            } catch (IllegalArgumentException e) {
                sendJson(ex, 400, errorJson("Invalid ThreatLevel: " + minLevelRaw));
                return;
            }
        }
        try {
            webhook.configure(
                    body.containsKey("webhookUrl") ? url : prev.webhookUrl(),
                    enabled != null ? enabled : prev.enabled(),
                    minLevel
            );
            WebhookNotifier.Snapshot updated = webhook.snapshot();
            String msg = updated.isConfigured()
                    ? "Outbound webhook saved (" + (updated.enabled() ? "enabled" : "paused") + ")."
                    : "Outbound webhook URL cleared.";
            sendJson(ex, 200, "{\"ok\":true,\"message\":" + JsonUtil.escape(msg) + "}");
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, errorJson(e.getMessage()));
        }
    }

    private void handleWebhookTest(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        if (requireAdmin(ex) == null) return;
        WebhookNotifier.DeliveryRecord rec = webhook.sendTestWebhook();
        boolean ok = "SENT".equals(rec.status());
        String msg = ok
                ? "Webhook test delivered (" + rec.detail() + ")."
                : "Webhook test failed: " + rec.detail();
        sendJson(ex, ok ? 200 : 400, "{\"ok\":" + ok + ",\"message\":" + JsonUtil.escape(msg) + "}");
    }

    // =====================================================================
    //  Website Monitoring Handlers (USER owns theirs, ADMIN sees all)
    // =====================================================================

    private void handleSiteAdd(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        DashboardAuthService.Session session = requireSession(ex);
        if (session == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String name = JsonUtil.str(body, "name");
        String url = JsonUtil.str(body, "url");
        String alertPhone = JsonUtil.str(body, "alertPhone");
        try {
            MonitoredSite site = siteMonitor.addSite(session.username(), name, url, alertPhone);
            siteMonitor.scanSite(site.siteId, session.username(), session.role() == DashboardAuthService.Role.ADMIN);
            sendJson(ex, 201, "{\"ok\":true,\"message\":\"Website added and initial security scan completed.\",\"site\":"
                    + siteJson(site, System.currentTimeMillis()) + "}");
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, errorJson(e.getMessage()));
        }
    }

    private void handleSiteScan(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        DashboardAuthService.Session session = requireSession(ex);
        if (session == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String siteId = JsonUtil.str(body, "siteId").trim();
        boolean isAdmin = session.role() == DashboardAuthService.Role.ADMIN;
        try {
            siteMonitor.scanSite(siteId, session.username(), isAdmin);
            MonitoredSite site = siteMonitor.getSite(siteId, session.username(), isAdmin);
            sendJson(ex, 200, "{\"ok\":true,\"message\":\"Security scan completed.\",\"site\":"
                    + siteJson(site, System.currentTimeMillis()) + "}");
        } catch (SecurityException e) {
            sendJson(ex, 403, errorJson(e.getMessage()));
        } catch (IllegalArgumentException e) {
            sendJson(ex, 404, errorJson(e.getMessage()));
        }
    }

    private void handleSiteToggle(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        DashboardAuthService.Session session = requireSession(ex);
        if (session == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String siteId = JsonUtil.str(body, "siteId").trim();
        Boolean enabled = JsonUtil.bool(body, "enabled");
        boolean isAdmin = session.role() == DashboardAuthService.Role.ADMIN;
        try {
            boolean state = siteMonitor.setMonitoring(siteId, session.username(), isAdmin, enabled == null || enabled);
            sendJson(ex, 200, "{\"ok\":true,\"enabled\":" + state + ",\"message\":\"Continuous monitoring "
                    + (state ? "enabled" : "paused") + ".\"}");
        } catch (SecurityException e) {
            sendJson(ex, 403, errorJson(e.getMessage()));
        } catch (IllegalArgumentException e) {
            sendJson(ex, 404, errorJson(e.getMessage()));
        }
    }

    private void handleSiteDelete(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        DashboardAuthService.Session session = requireSession(ex);
        if (session == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String siteId = JsonUtil.str(body, "siteId").trim();
        boolean isAdmin = session.role() == DashboardAuthService.Role.ADMIN;
        try {
            siteMonitor.deleteSite(siteId, session.username(), isAdmin);
            sendJson(ex, 200, "{\"ok\":true,\"message\":\"Website removed.\"}");
        } catch (SecurityException e) {
            sendJson(ex, 403, errorJson(e.getMessage()));
        } catch (IllegalArgumentException e) {
            sendJson(ex, 404, errorJson(e.getMessage()));
        }
    }

    private void handleSiteSimulate(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        DashboardAuthService.Session session = requireSession(ex);
        if (session == null) return;
        if (!auth.getConfig().demoMode) {
            sendJson(ex, 400, errorJson("Enable Optional Demo Mode to run simulated attacks on a website."));
            return;
        }
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String siteId = JsonUtil.str(body, "siteId").trim();
        String scenRaw = JsonUtil.str(body, "scenario").trim();
        Scenario scenario;
        try {
            scenario = scenRaw.isEmpty() ? Scenario.FULL_ASSAULT : Scenario.valueOf(scenRaw);
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, errorJson("Unknown scenario: " + scenRaw));
            return;
        }

        boolean isAdmin = session.role() == DashboardAuthService.Role.ADMIN;
        try {
            List<LoginResult> results = siteMonitor.simulateAttackOnSite(
                    siteId, session.username(), isAdmin, scenario, System.currentTimeMillis());
            sendJson(ex, 200, "{\"ok\":true,\"count\":" + results.size()
                    + ",\"message\":\"Executed " + scenario.name() + " against website (" + results.size() + " attempts).\"}");
        } catch (SecurityException e) {
            sendJson(ex, 403, errorJson(e.getMessage()));
        } catch (IllegalArgumentException e) {
            sendJson(ex, 404, errorJson(e.getMessage()));
        }
    }

    /** 1-click live webhook verification from inside the Website Inspector. */
    private void handleSiteWebhookTest(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "POST")) return;
        DashboardAuthService.Session session = requireSession(ex);
        if (session == null) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String siteId = JsonUtil.str(body, "siteId").trim();
        String username = JsonUtil.str(body, "username").trim();
        if (username.isEmpty()) username = "webhook-probe";
        Boolean success = JsonUtil.bool(body, "success");
        String ip = JsonUtil.str(body, "ip").trim();
        if (ip.isEmpty()) ip = extractClientIp(ex);
        boolean isAdmin = session.role() == DashboardAuthService.Role.ADMIN;

        try {
            MonitoredSite site = siteMonitor.getSite(siteId, session.username(), isAdmin);
            LoginResult res = siteMonitor.ingestExternalAttempt(
                    site.siteId, site.ingestKey, username, null,
                    success != null && success, ip, System.currentTimeMillis());
            sendJson(ex, 200, loginResultJson(res));
        } catch (SecurityException e) {
            sendJson(ex, 403, errorJson(e.getMessage()));
        } catch (IllegalArgumentException e) {
            sendJson(ex, 404, errorJson(e.getMessage()));
        }
    }

    /** External website webhook: supports CORS + authenticates via siteId + ingestKey. */
    private void handleSiteIngest(HttpExchange ex) throws IOException {
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        ex.getResponseHeaders().set("Access-Control-Allow-Methods", "POST, OPTIONS");
        ex.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type");
        if ("OPTIONS".equalsIgnoreCase(ex.getRequestMethod())) {
            ex.sendResponseHeaders(204, -1);
            ex.close();
            return;
        }
        if (!requireMethod(ex, "POST")) return;
        Map<String, Object> body = readJsonBody(ex);
        if (body == null) return;

        String siteId = JsonUtil.str(body, "siteId").trim();
        String ingestKey = JsonUtil.str(body, "ingestKey").trim();
        String username = JsonUtil.str(body, "username").trim();
        String password = body.containsKey("password") ? JsonUtil.str(body, "password") : null;
        Boolean success = JsonUtil.bool(body, "success");
        String ip = JsonUtil.str(body, "ip").trim();
        if (ip.isEmpty()) ip = extractClientIp(ex);

        if (username.isEmpty()) {
            sendJson(ex, 400, errorJson("username is required."));
            return;
        }
        if (!BlocklistService.isValidIpv4(ip)) {
            sendJson(ex, 400, errorJson("Valid IPv4 address is required."));
            return;
        }
        try {
            LoginResult res = siteMonitor.ingestExternalAttempt(
                    siteId, ingestKey, username, password, success, ip, System.currentTimeMillis());
            sendJson(ex, 200, loginResultJson(res));
        } catch (SecurityException e) {
            sendJson(ex, 403, errorJson(e.getMessage()));
        }
    }

    // =====================================================================
    //  Static File Handler
    // =====================================================================

    private void handleStatic(HttpExchange ex) throws IOException {
        if (!requireMethod(ex, "GET")) return;
        String rawPath = ex.getRequestURI().getPath();
        String rel = "/".equals(rawPath) ? "index.html" : rawPath.substring(1);
        if (rel.contains("..")) {
            sendText(ex, 403, "text/plain; charset=utf-8", "Forbidden");
            return;
        }

        Path target = webRoot.resolve(rel).normalize();
        if (!target.startsWith(webRoot) || !Files.isRegularFile(target)) {
            sendText(ex, 404, "text/plain; charset=utf-8", "Not found");
            return;
        }

        byte[] data = Files.readAllBytes(target);
        ex.getResponseHeaders().set("Content-Type", contentType(rel));
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        if ("cybershield-agent.js".equals(rel)) {
            ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        }
        ex.sendResponseHeaders(200, data.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(data);
        }
    }

    // =====================================================================
    //  JSON Serialization
    // =====================================================================

    private String buildStateJson(DashboardAuthService.Session session) {
        synchronized (auth) {
            long now = System.currentTimeMillis();
            boolean isAdmin = session.role() == DashboardAuthService.Role.ADMIN;
            SecurityConfig cfg = auth.getConfig();

            StringBuilder sb = new StringBuilder(4096);
            sb.append('{');
            sb.append("\"now\":").append(now).append(',');
            sb.append("\"currentUser\":{")
              .append("\"username\":").append(JsonUtil.escape(session.username())).append(',')
              .append("\"role\":").append(JsonUtil.escape(session.role().name()))
              .append("},");

            if (isAdmin) {
                AuthService.HealthReport health = auth.health(now);
                AuthService.Stats stats = auth.stats(now);
                List<AuthService.AccountStatus> accounts = auth.accountStatuses(now);
                List<AuthService.IpStatus> ips = auth.ipStatuses(now);
                List<LoginEvent> events = auth.getEventLog();
                List<ThreatAlert> alerts = auth.getAlerts();
                List<TimelineEntry> timeline = auth.getTimeline();
                Map<String, String> blocklist = auth.getBlocklist();

                // health
                sb.append("\"health\":{")
                  .append("\"score\":").append(health.score()).append(',')
                  .append("\"label\":").append(JsonUtil.escape(health.label())).append(',')
                  .append("\"lines\":").append(JsonUtil.stringList(health.lines()))
                  .append("},");

                // stats
                sb.append("\"stats\":{")
                  .append("\"attempts\":").append(stats.attempts()).append(',')
                  .append("\"successes\":").append(stats.successes()).append(',')
                  .append("\"failures\":").append(stats.failures()).append(',')
                  .append("\"rejected\":").append(stats.rejected()).append(',')
                  .append("\"lockedNow\":").append(stats.lockedNow()).append(',')
                  .append("\"blockedIps\":").append(stats.blockedIps()).append(',')
                  .append("\"alerts\":").append(stats.alerts())
                  .append("},");

                // accounts
                sb.append("\"accounts\":[");
                for (int i = 0; i < accounts.size(); i++) {
                    if (i > 0) sb.append(',');
                    AuthService.AccountStatus a = accounts.get(i);
                    sb.append('{')
                      .append("\"username\":").append(JsonUtil.escape(a.username())).append(',')
                      .append("\"locked\":").append(a.locked()).append(',')
                      .append("\"remainingMs\":").append(a.remainingMs()).append(',')
                      .append("\"failures\":").append(a.failures()).append(',')
                      .append("\"distinctIps\":").append(a.distinctIps()).append(',')
                      .append("\"risk\":").append(a.risk()).append(',')
                      .append("\"level\":").append(JsonUtil.escape(a.level().name())).append(',')
                      .append("\"timesLocked\":").append(a.timesLocked())
                      .append('}');
                }
                sb.append("],");

                // ips
                sb.append("\"ips\":[");
                for (int i = 0; i < ips.size(); i++) {
                    if (i > 0) sb.append(',');
                    AuthService.IpStatus ip = ips.get(i);
                    sb.append('{')
                      .append("\"ip\":").append(JsonUtil.escape(ip.ip())).append(',')
                      .append("\"failures\":").append(ip.failures()).append(',')
                      .append("\"distinctUsers\":").append(ip.distinctUsers()).append(',')
                      .append("\"risk\":").append(ip.risk()).append(',')
                      .append("\"level\":").append(JsonUtil.escape(ip.level().name())).append(',')
                      .append("\"blocked\":").append(ip.blocked())
                      .append('}');
                }
                sb.append("],");

                // newest events first (capped at MAX_EVENTS_RETURNED)
                sb.append("\"events\":[");
                int shown = 0;
                for (int i = events.size() - 1; i >= 0 && shown < MAX_EVENTS_RETURNED; i--, shown++) {
                    if (shown > 0) sb.append(',');
                    sb.append(loginEventJson(events.get(i)));
                }
                sb.append("],");

                // alerts (newest first)
                sb.append("\"alerts\":[");
                for (int i = alerts.size() - 1, idx = 0; i >= 0; i--, idx++) {
                    if (idx > 0) sb.append(',');
                    sb.append(alertJson(alerts.get(i)));
                }
                sb.append("],");

                // timeline (chronological order for replay)
                long t0 = timeline.isEmpty() ? 0 : timeline.get(0).getTimestamp();
                sb.append("\"timeline\":[");
                for (int i = 0; i < timeline.size(); i++) {
                    if (i > 0) sb.append(',');
                    TimelineEntry t = timeline.get(i);
                    sb.append('{')
                      .append("\"offsetSec\":").append(String.format(java.util.Locale.ROOT, "%.1f", (t.getTimestamp() - t0) / 1000.0)).append(',')
                      .append("\"timestamp\":").append(t.getTimestamp()).append(',')
                      .append("\"time\":").append(JsonUtil.escape(TIME_FMT.format(Instant.ofEpochMilli(t.getTimestamp())))).append(',')
                      .append("\"kind\":").append(JsonUtil.escape(t.getKind().name())).append(',')
                      .append("\"level\":").append(t.getLevel() == null ? "null" : JsonUtil.escape(t.getLevel().name())).append(',')
                      .append("\"label\":").append(JsonUtil.escape(t.label())).append(',')
                      .append("\"text\":").append(JsonUtil.escape(t.getText()))
                      .append('}');
                }
                sb.append("],");

                // blocklist
                sb.append("\"blocklist\":[");
                int bIdx = 0;
                for (Map.Entry<String, String> b : blocklist.entrySet()) {
                    if (bIdx++ > 0) sb.append(',');
                    sb.append('{')
                      .append("\"ip\":").append(JsonUtil.escape(b.getKey())).append(',')
                      .append("\"reason\":").append(JsonUtil.escape(b.getValue()))
                      .append('}');
                }
                sb.append("],");

                // demo users (ADMIN manual login tab only)
                sb.append("\"demoUsers\":[");
                int uIdx = 0;
                for (Map.Entry<String, String> u : AuthService.DEMO_USERS.entrySet()) {
                    if (uIdx++ > 0) sb.append(',');
                    sb.append('{')
                      .append("\"username\":").append(JsonUtil.escape(u.getKey())).append(',')
                      .append("\"password\":").append(JsonUtil.escape(u.getValue()))
                      .append('}');
                }
                sb.append("],");
            }

            // config
            sb.append("\"config\":{")
              .append("\"windowSec\":").append(cfg.windowMs / 1000).append(',')
              .append("\"bruteForceThreshold\":").append(cfg.bruteForceThreshold).append(',')
              .append("\"ipAttackThreshold\":").append(cfg.ipAttackThreshold).append(',')
              .append("\"enumerationThreshold\":").append(cfg.enumerationThreshold).append(',')
              .append("\"distributedIps\":").append(cfg.distributedIps).append(',')
              .append("\"distributedFailures\":").append(cfg.distributedFailures).append(',')
              .append("\"suspiciousSuccessFailures\":").append(cfg.suspiciousSuccessFailures).append(',')
              .append("\"lockDurationSec\":").append(cfg.lockDurationMs / 1000).append(',')
              .append("\"autoLock\":").append(cfg.autoLock).append(',')
              .append("\"autoBlock\":").append(cfg.autoBlock).append(',')
              .append("\"demoMode\":").append(cfg.demoMode).append(',')
              .append("\"summary\":").append(JsonUtil.escape(cfg.summary()))
              .append("},");

            // twilio status & delivery log (ADMIN only; never exposes authToken)
            if (isAdmin) {
                TwilioNotifier.Snapshot tw = twilio.snapshot();
                List<TwilioNotifier.DeliveryRecord> twHistory = twilio.getHistory();
                sb.append("\"twilio\":{")
                  .append("\"configured\":").append(tw.isConfigured()).append(',')
                  .append("\"mode\":").append(JsonUtil.escape(tw.mode())).append(',')
                  .append("\"enabled\":").append(tw.enabled()).append(',')
                  .append("\"accountSidMasked\":").append(JsonUtil.escape(twilio.maskedAccountSid())).append(',')
                  .append("\"hasAuthToken\":").append(tw.authToken() != null && !tw.authToken().isBlank()).append(',')
                  .append("\"fromNumber\":").append(JsonUtil.escape(tw.fromNumber())).append(',')
                  .append("\"toNumber\":").append(JsonUtil.escape(tw.toNumber())).append(',')
                  .append("\"minLevel\":").append(JsonUtil.escape(tw.minLevel().name())).append(',')
                  .append("\"channel\":").append(JsonUtil.escape(tw.channel())).append(',')
                  .append("\"history\":[");
                for (int i = 0; i < twHistory.size(); i++) {
                    if (i > 0) sb.append(',');
                    sb.append(deliveryRecordJson(twHistory.get(i)));
                }
                sb.append("]},");

                WebhookNotifier.Snapshot wh = webhook.snapshot();
                List<WebhookNotifier.DeliveryRecord> whHist = webhook.getHistory();
                sb.append("\"webhook\":{")
                  .append("\"configured\":").append(wh.isConfigured()).append(',')
                  .append("\"enabled\":").append(wh.enabled()).append(',')
                  .append("\"url\":").append(JsonUtil.escape(wh.webhookUrl())).append(',')
                  .append("\"minLevel\":").append(JsonUtil.escape(wh.minLevel().name())).append(',')
                  .append("\"history\":[");
                for (int i = 0; i < whHist.size(); i++) {
                    if (i > 0) sb.append(',');
                    WebhookNotifier.DeliveryRecord r = whHist.get(i);
                    sb.append('{')
                      .append("\"time\":").append(JsonUtil.escape(r.time())).append(',')
                      .append("\"level\":").append(JsonUtil.escape(r.level())).append(',')
                      .append("\"subject\":").append(JsonUtil.escape(r.subject())).append(',')
                      .append("\"url\":").append(JsonUtil.escape(r.url())).append(',')
                      .append("\"status\":").append(JsonUtil.escape(r.status())).append(',')
                      .append("\"detail\":").append(JsonUtil.escape(r.detail()))
                      .append('}');
                }
                sb.append("]},");
            } else {
                sb.append("\"twilio\":null,\"webhook\":null,");
            }

            // monitored websites: USER sees only theirs; ADMIN sees ALL users' websites
            List<MonitoredSite> visibleSites = isAdmin
                    ? siteMonitor.allSites()
                    : siteMonitor.sitesForUser(session.username());
            sb.append("\"sites\":[");
            for (int i = 0; i < visibleSites.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(siteJson(visibleSites.get(i), now));
            }
            sb.append(']');

            sb.append('}');
            return sb.toString();
        }
    }

    private String siteJson(MonitoredSite s, long now) {
        synchronized (s) {
            AuthService.Stats st = s.siteAuth.stats(now);
            List<ThreatAlert> siteAlerts = s.siteAuth.getAlerts();
            List<LoginEvent> siteEvents = s.siteAuth.getEventLog();
            List<AuthService.IpStatus> siteIps = s.siteAuth.ipStatuses(now);

            StringBuilder sb = new StringBuilder(1024);
            sb.append('{')
              .append("\"siteId\":").append(JsonUtil.escape(s.siteId)).append(',')
              .append("\"ownerUsername\":").append(JsonUtil.escape(s.ownerUsername)).append(',')
              .append("\"name\":").append(JsonUtil.escape(s.name)).append(',')
              .append("\"url\":").append(JsonUtil.escape(s.url)).append(',')
              .append("\"alertPhone\":").append(JsonUtil.escape(s.alertPhone)).append(',')
              .append("\"ingestKey\":").append(JsonUtil.escape(s.ingestKey)).append(',')
              .append("\"monitoringEnabled\":").append(s.monitoringEnabled).append(',')
              .append("\"lastCheckedAt\":").append(s.lastCheckedAt).append(',')
              .append("\"lastCheckedTime\":").append(JsonUtil.escape(
                      s.lastCheckedAt == 0 ? "Never" : TIME_FMT.format(Instant.ofEpochMilli(s.lastCheckedAt)))).append(',')
              .append("\"reachability\":").append(JsonUtil.escape(s.reachability)).append(',')
              .append("\"httpStatus\":").append(s.httpStatus).append(',')
              .append("\"latencyMs\":").append(s.latencyMs).append(',')
              .append("\"httpsEnabled\":").append(s.httpsEnabled).append(',')
              .append("\"scanScore\":").append(s.scanScore).append(',')
              .append("\"healthScore\":").append(s.effectiveHealthScore(now)).append(',')
              .append("\"stats\":{")
              .append("\"attempts\":").append(st.attempts()).append(',')
              .append("\"failures\":").append(st.failures()).append(',')
              .append("\"rejected\":").append(st.rejected()).append(',')
              .append("\"lockedNow\":").append(st.lockedNow()).append(',')
              .append("\"blockedIps\":").append(st.blockedIps()).append(',')
              .append("\"alerts\":").append(st.alerts())
              .append("},");

            sb.append("\"scanFindings\":[");
            for (int i = 0; i < s.scanFindings.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(siteFindingJson(s.scanFindings.get(i)));
            }
            sb.append("],");

            sb.append("\"threatFeed\":[");
            for (int i = 0; i < s.threatFeed.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(siteFindingJson(s.threatFeed.get(i)));
            }
            sb.append("],");

            sb.append("\"alerts\":[");
            for (int i = siteAlerts.size() - 1, idx = 0; i >= 0; i--, idx++) {
                if (idx > 0) sb.append(',');
                sb.append(alertJson(siteAlerts.get(i)));
            }
            sb.append("],");

            sb.append("\"events\":[");
            int shown = 0;
            for (int i = siteEvents.size() - 1; i >= 0 && shown < 50; i--, shown++) {
                if (shown > 0) sb.append(',');
                sb.append(loginEventJson(siteEvents.get(i)));
            }
            sb.append("],");

            sb.append("\"ips\":[");
            for (int i = 0; i < siteIps.size(); i++) {
                if (i > 0) sb.append(',');
                AuthService.IpStatus ip = siteIps.get(i);
                sb.append('{')
                  .append("\"ip\":").append(JsonUtil.escape(ip.ip())).append(',')
                  .append("\"failures\":").append(ip.failures()).append(',')
                  .append("\"risk\":").append(ip.risk()).append(',')
                  .append("\"level\":").append(JsonUtil.escape(ip.level().name())).append(',')
                  .append("\"blocked\":").append(ip.blocked())
                  .append('}');
            }
            sb.append(']');

            sb.append('}');
            return sb.toString();
        }
    }

    private String siteFindingJson(SiteFinding f) {
        return "{"
                + "\"timestamp\":" + f.timestamp() + ","
                + "\"time\":" + JsonUtil.escape(f.time()) + ","
                + "\"source\":" + JsonUtil.escape(f.source()) + ","
                + "\"severity\":" + JsonUtil.escape(f.severity()) + ","
                + "\"title\":" + JsonUtil.escape(f.title()) + ","
                + "\"detail\":" + JsonUtil.escape(f.detail())
                + "}";
    }

    private String deliveryRecordJson(TwilioNotifier.DeliveryRecord r) {
        return "{"
                + "\"timestamp\":" + r.timestamp() + ","
                + "\"time\":" + JsonUtil.escape(r.time()) + ","
                + "\"level\":" + JsonUtil.escape(r.level()) + ","
                + "\"subject\":" + JsonUtil.escape(r.subject()) + ","
                + "\"to\":" + JsonUtil.escape(r.to()) + ","
                + "\"channel\":" + JsonUtil.escape(r.channel()) + ","
                + "\"status\":" + JsonUtil.escape(r.status()) + ","
                + "\"detail\":" + JsonUtil.escape(r.detail()) + ","
                + "\"body\":" + JsonUtil.escape(r.body())
                + "}";
    }

    private String loginResultJson(LoginResult r) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"ok\":true,")
          .append("\"message\":").append(JsonUtil.escape(r.getMessage())).append(',')
          .append("\"risk\":").append(r.getRisk()).append(',')
          .append("\"event\":").append(loginEventJson(r.getEvent())).append(',')
          .append("\"alerts\":[");
        List<ThreatAlert> alerts = r.getAlerts();
        for (int i = 0; i < alerts.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(alertJson(alerts.get(i)));
        }
        sb.append("]}");
        return sb.toString();
    }

    private String loginEventJson(LoginEvent ev) {
        return "{"
                + "\"username\":" + JsonUtil.escape(ev.getUsername()) + ","
                + "\"ip\":" + JsonUtil.escape(ev.getIp()) + ","
                + "\"outcome\":" + JsonUtil.escape(ev.getOutcome().name()) + ","
                + "\"timestamp\":" + ev.getTimestamp() + ","
                + "\"time\":" + JsonUtil.escape(ev.timeText())
                + "}";
    }

    private String alertJson(ThreatAlert a) {
        return "{"
                + "\"timestamp\":" + a.getTimestamp() + ","
                + "\"time\":" + JsonUtil.escape(TIME_FMT.format(Instant.ofEpochMilli(a.getTimestamp()))) + ","
                + "\"type\":" + JsonUtil.escape(a.getType().name()) + ","
                + "\"typeLabel\":" + JsonUtil.escape(a.getType().getLabel()) + ","
                + "\"level\":" + JsonUtil.escape(a.getLevel().name()) + ","
                + "\"subject\":" + JsonUtil.escape(a.getSubject()) + ","
                + "\"riskScore\":" + a.getRiskScore() + ","
                + "\"explanation\":" + JsonUtil.escape(a.getExplanation()) + ","
                + "\"action\":" + JsonUtil.escape(a.getAction()) + ","
                + "\"evidence\":" + JsonUtil.stringList(a.getEvidence())
                + "}";
    }

    private static String errorJson(String message) {
        return "{\"ok\":false,\"message\":" + JsonUtil.escape(message) + "}";
    }

    private DashboardAuthService.Session requireSession(HttpExchange ex) throws IOException {
        DashboardAuthService.Session s = dashboardAuth.authenticate(extractSessionToken(ex), System.currentTimeMillis());
        if (s == null) {
            sendJson(ex, 401, "{\"ok\":false,\"authenticated\":false,\"message\":\"Authentication required. Please sign in.\"}");
            return null;
        }
        return s;
    }

    private DashboardAuthService.Session requireAdmin(HttpExchange ex) throws IOException {
        DashboardAuthService.Session s = requireSession(ex);
        if (s == null) return null;
        if (s.role() != DashboardAuthService.Role.ADMIN) {
            sendJson(ex, 403, errorJson("Admin role required for this action."));
            return null;
        }
        return s;
    }

    private static String extractSessionToken(HttpExchange ex) {
        String authHeader = ex.getRequestHeaders().getFirst("Authorization");
        if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return authHeader.substring(7).trim();
        }
        List<String> cookieHeaders = ex.getRequestHeaders().get("Cookie");
        if (cookieHeaders == null) return null;
        for (String header : cookieHeaders) {
            for (String part : header.split(";")) {
                String trimmed = part.trim();
                int eq = trimmed.indexOf('=');
                if (eq > 0 && SESSION_COOKIE.equals(trimmed.substring(0, eq).trim())) {
                    return trimmed.substring(eq + 1).trim();
                }
            }
        }
        return null;
    }

    private static String extractClientIp(HttpExchange ex) {
        String forwarded = ex.getRequestHeaders().getFirst("X-Forwarded-For");
        String raw = (forwarded != null && !forwarded.isBlank())
                ? forwarded.split(",")[0].trim()
                : (ex.getRemoteAddress() != null && ex.getRemoteAddress().getAddress() != null
                        ? ex.getRemoteAddress().getAddress().getHostAddress() : "127.0.0.1");
        if ("0:0:0:0:0:0:0:1".equals(raw) || "::1".equals(raw)) return "127.0.0.1";
        return raw;
    }

    private static void setSessionCookie(HttpExchange ex, String token, int maxAgeSec) {
        String cookie = SESSION_COOKIE + "=" + token
                + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" + maxAgeSec;
        ex.getResponseHeaders().add("Set-Cookie", cookie);
    }

    // =====================================================================
    //  HTTP Utilities
    // =====================================================================

    private static boolean requireMethod(HttpExchange ex, String expected) throws IOException {
        if (expected.equalsIgnoreCase(ex.getRequestMethod())) return true;
        sendJson(ex, 405, errorJson("Method not allowed"));
        return false;
    }

    private static Map<String, Object> readJsonBody(HttpExchange ex) throws IOException {
        try (InputStream is = ex.getRequestBody()) {
            String raw = new String(is.readAllBytes(), StandardCharsets.UTF_8);
            if (raw.isBlank()) return Map.of();
            return JsonUtil.parseObject(raw);
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, errorJson("Invalid JSON payload: " + e.getMessage()));
            return null;
        }
    }

    private static void sendJson(HttpExchange ex, int status, String json) throws IOException {
        sendText(ex, status, "application/json; charset=utf-8", json);
    }

    private static void sendText(HttpExchange ex, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String contentType(String path) {
        if (path.endsWith(".html")) return "text/html; charset=utf-8";
        if (path.endsWith(".css")) return "text/css; charset=utf-8";
        if (path.endsWith(".js")) return "application/javascript; charset=utf-8";
        if (path.endsWith(".svg")) return "image/svg+xml";
        return "application/octet-stream";
    }

    private static int resolvePort(String[] args) {
        for (String arg : args) {
            if (!arg.startsWith("--")) {
                try {
                    return Integer.parseInt(arg);
                } catch (NumberFormatException ignored) {
                    // fall through
                }
            }
        }
        String env = System.getenv("PORT");
        if (env != null && !env.isBlank()) {
            try {
                return Integer.parseInt(env.trim());
            } catch (NumberFormatException ignored) {
                // fall through
            }
        }
        return DEFAULT_PORT;
    }

    private static boolean hasFlag(String[] args, String flag) {
        for (String a : args) {
            if (flag.equalsIgnoreCase(a)) return true;
        }
        return false;
    }

    private static Path resolveWebRoot() {
        Path direct = Paths.get("web");
        if (Files.isDirectory(direct)) return direct.toAbsolutePath().normalize();
        Path nested = Paths.get("CyberShield", "web");
        if (Files.isDirectory(nested)) return nested.toAbsolutePath().normalize();
        return direct.toAbsolutePath().normalize();
    }
}
