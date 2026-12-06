package service;

import model.LoginResult;
import model.ThreatAlert;
import model.ThreatLevel;
import simulation.AttackSimulator;
import simulation.AttackSimulator.Scenario;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;

/**
 * Monitors user-submitted websites for both immediate security posture issues (HTTPS, security headers,
 * reachability/outages) and ongoing/future login threats via per-site AuthService DSA sliding windows
 * and periodic background scanning.
 */
public class WebsiteMonitorService {

    private static final int MAX_THREAT_FEED = 120;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    public record SiteFinding(
            long timestamp,
            String time,
            String source,      // "SCAN" or "LOGIN_ENGINE"
            String severity,    // LOW, MEDIUM, HIGH, CRITICAL
            String title,
            String detail
    ) {}

    public record ScanResult(
            boolean reachable,
            int httpStatus,
            long latencyMs,
            boolean httpsEnabled,
            int securityScore,
            List<SiteFinding> findings,
            String errorMessage
    ) {}

    @FunctionalInterface
    public interface SiteProbe {
        ScanResult probe(String url);
    }

    public static final class MonitoredSite {
        public final String siteId;
        public final String ownerUsername;
        public final String name;
        public final String url;
        public final String ingestKey;
        public final long createdAt;
        public final String alertPhone;
        public final AuthService siteAuth = new AuthService();

        public boolean monitoringEnabled = true;
        public long lastCheckedAt = 0;
        public String reachability = "PENDING";
        public int httpStatus = 0;
        public long latencyMs = 0;
        public boolean httpsEnabled;
        public int scanScore = 100;
        public List<SiteFinding> scanFindings = new ArrayList<>();
        public final List<SiteFinding> threatFeed = new ArrayList<>();

        MonitoredSite(String siteId, String ownerUsername, String name, String url,
                      String ingestKey, String alertPhone, long createdAt) {
            this.siteId = siteId;
            this.ownerUsername = ownerUsername;
            this.name = name;
            this.url = url;
            this.ingestKey = ingestKey;
            this.alertPhone = alertPhone == null ? "" : alertPhone.trim();
            this.createdAt = createdAt;
            this.httpsEnabled = url.toLowerCase().startsWith("https://");
        }

        public synchronized void addFeedItem(SiteFinding f) {
            threatFeed.add(0, f);
            if (threatFeed.size() > MAX_THREAT_FEED) {
                threatFeed.remove(threatFeed.size() - 1);
            }
        }

        public synchronized int effectiveHealthScore(long now) {
            int loginScore = siteAuth.health(now).score();
            if ("PENDING".equals(reachability)) return loginScore;
            return Math.min(loginScore, scanScore);
        }
    }

    private final SiteProbe probe;
    private final AttackSimulator simulator = new AttackSimulator();
    private final Map<String, MonitoredSite> sites = new LinkedHashMap<>();
    private final List<BiConsumer<ThreatAlert, String>> globalAlertListeners = new ArrayList<>();
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "cybershield-site-monitor");
        t.setDaemon(true);
        return t;
    });
    private int nextId = 1;

    public WebsiteMonitorService() {
        this(new HttpSiteProbe());
    }

    public WebsiteMonitorService(SiteProbe probe) {
        this.probe = probe;
    }

    public void addGlobalAlertListener(BiConsumer<ThreatAlert, String> listener) {
        synchronized (globalAlertListeners) {
            globalAlertListeners.add(listener);
        }
    }

    /** Starts periodic background scanning so future website threats/outages are caught automatically. */
    public void startPeriodicMonitoring(long intervalSeconds) {
        scheduler.scheduleAtFixedRate(this::scanAllEnabledSites, intervalSeconds, intervalSeconds, TimeUnit.SECONDS);
    }

    public void shutdown() {
        scheduler.shutdownNow();
    }

    public synchronized MonitoredSite addSite(String ownerUsername, String rawName, String rawUrl) {
        return addSite(ownerUsername, rawName, rawUrl, "");
    }

    public synchronized MonitoredSite addSite(String ownerUsername, String rawName, String rawUrl, String alertPhone) {
        String cleanUrl = normalizeAndValidateUrl(rawUrl);
        String owner = ownerUsername == null ? "" : ownerUsername.trim().toLowerCase();
        if (owner.isEmpty()) throw new IllegalArgumentException("Owner username is required.");

        URI uri = URI.create(cleanUrl);
        String name = (rawName == null || rawName.isBlank()) ? uri.getHost() : rawName.trim();
        String siteId = "site-" + (nextId++);
        String ingestKey = PasswordUtil.newToken().substring(0, 24);

        MonitoredSite site = new MonitoredSite(siteId, owner, name, cleanUrl, ingestKey, alertPhone, System.currentTimeMillis());
        site.siteAuth.addAlertListener(alert -> {
            site.addFeedItem(new SiteFinding(
                    alert.getTimestamp(),
                    TIME_FMT.format(Instant.ofEpochMilli(alert.getTimestamp())),
                    "LOGIN_ENGINE",
                    alert.getLevel().name(),
                    "[" + site.name + "] " + alert.getType().getLabel() + " (" + alert.getSubject() + ")",
                    alert.getExplanation() + " | Action: " + alert.getAction()
            ));
            notifyGlobalAlert(alert, site.alertPhone);
        });

        sites.put(siteId, site);
        return site;
    }

    /** Runs an immediate security & availability scan for a site. */
    public ScanResult scanSite(String siteId, String actorUsername, boolean isAdmin) {
        MonitoredSite site = requireAccess(siteId, actorUsername, isAdmin);
        return runScan(site);
    }

    public synchronized boolean setMonitoring(String siteId, String actorUsername, boolean isAdmin, boolean enabled) {
        MonitoredSite site = requireAccess(siteId, actorUsername, isAdmin);
        site.monitoringEnabled = enabled;
        return site.monitoringEnabled;
    }

    public synchronized void deleteSite(String siteId, String actorUsername, boolean isAdmin) {
        requireAccess(siteId, actorUsername, isAdmin);
        sites.remove(siteId);
    }

    public synchronized List<LoginResult> simulateAttackOnSite(
            String siteId, String actorUsername, boolean isAdmin, Scenario scenario, long now) {
        MonitoredSite site = requireAccess(siteId, actorUsername, isAdmin);
        int count = simulator.buildScenario(scenario).size();
        long stepMs = 500L;
        long start = now - (count * stepMs);
        return simulator.runInstant(scenario, site.siteAuth, start, stepMs);
    }

    /**
     * Ingests a login attempt from a user's external website using siteId + ingestKey authentication.
     */
    public LoginResult ingestExternalAttempt(
            String siteId, String ingestKey, String username, String password, Boolean success, String ip, long now) {
        MonitoredSite site;
        synchronized (this) {
            site = sites.get(siteId);
        }
        if (site == null || ingestKey == null || !site.ingestKey.equals(ingestKey.trim())) {
            throw new SecurityException("Invalid siteId or ingestKey.");
        }
        if (password != null && !password.isEmpty() && success == null) {
            return site.siteAuth.attemptLogin(username, password, ip, now);
        }
        return site.siteAuth.recordExternalAttempt(username, ip, Boolean.TRUE.equals(success), now);
    }

    public synchronized List<MonitoredSite> sitesForUser(String username) {
        String owner = username == null ? "" : username.trim().toLowerCase();
        List<MonitoredSite> list = new ArrayList<>();
        for (MonitoredSite s : sites.values()) {
            if (s.ownerUsername.equals(owner)) list.add(s);
        }
        return list;
    }

    public synchronized List<MonitoredSite> allSites() {
        return new ArrayList<>(sites.values());
    }

    public synchronized MonitoredSite getSite(String siteId, String actorUsername, boolean isAdmin) {
        return requireAccess(siteId, actorUsername, isAdmin);
    }

    private synchronized MonitoredSite requireAccess(String siteId, String actorUsername, boolean isAdmin) {
        MonitoredSite site = sites.get(siteId);
        if (site == null) throw new IllegalArgumentException("Website not found: " + siteId);
        String actor = actorUsername == null ? "" : actorUsername.trim().toLowerCase();
        if (!isAdmin && !site.ownerUsername.equals(actor)) {
            throw new SecurityException("You do not have access to this website.");
        }
        return site;
    }

    private void scanAllEnabledSites() {
        List<MonitoredSite> snapshot;
        synchronized (this) {
            snapshot = new ArrayList<>(sites.values());
        }
        for (MonitoredSite site : snapshot) {
            if (site.monitoringEnabled) {
                try {
                    runScan(site);
                } catch (Exception ignored) {
                    // keep monitor loop resilient
                }
            }
        }
    }

    private ScanResult runScan(MonitoredSite site) {
        ScanResult result = probe.probe(site.url);
        long now = System.currentTimeMillis();
        String prevReachability;
        synchronized (site) {
            prevReachability = site.reachability;
            site.lastCheckedAt = now;
            site.reachability = result.reachable() ? "ONLINE" : "UNREACHABLE";
            site.httpStatus = result.httpStatus();
            site.latencyMs = result.latencyMs();
            site.httpsEnabled = result.httpsEnabled();
            site.scanScore = result.securityScore();
            site.scanFindings = new ArrayList<>(result.findings());
        }

        // Record critical changes or findings into threatFeed so ongoing threats are visible in timeline
        boolean firstScan = "PENDING".equals(prevReachability);
        if (!result.reachable()) {
            site.addFeedItem(new SiteFinding(
                    now, TIME_FMT.format(Instant.ofEpochMilli(now)), "SCAN", "CRITICAL",
                    "[" + site.name + "] Website unreachable / possible downtime",
                    result.errorMessage() == null ? "Failed to connect to " + site.url : result.errorMessage()
            ));
        } else {
            for (SiteFinding f : result.findings()) {
                if (firstScan || "HIGH".equals(f.severity()) || "CRITICAL".equals(f.severity())) {
                    site.addFeedItem(f);
                }
            }
            if (firstScan && result.findings().isEmpty()) {
                site.addFeedItem(new SiteFinding(
                        now, TIME_FMT.format(Instant.ofEpochMilli(now)), "SCAN", "LOW",
                        "[" + site.name + "] Security posture healthy (HTTP " + result.httpStatus() + ")",
                        "HTTPS enabled and core security headers present (" + result.latencyMs() + " ms)."
                ));
            }
        }
        return result;
    }

    private void notifyGlobalAlert(ThreatAlert alert, String alertPhone) {
        List<BiConsumer<ThreatAlert, String>> copy;
        synchronized (globalAlertListeners) {
            copy = new ArrayList<>(globalAlertListeners);
        }
        for (BiConsumer<ThreatAlert, String> l : copy) {
            l.accept(alert, alertPhone);
        }
    }

    public static String normalizeAndValidateUrl(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("Website URL is required.");
        }
        String candidate = raw.trim();
        if (!candidate.toLowerCase().startsWith("http://") && !candidate.toLowerCase().startsWith("https://")) {
            candidate = "https://" + candidate;
        }
        URI uri;
        try {
            uri = URI.create(candidate);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid website URL.");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw new IllegalArgumentException("Only http:// and https:// URLs are supported.");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalArgumentException("Website URL must include a valid domain or host.");
        }
        return uri.toString();
    }

    /** Real HTTP security header & availability probe using JDK's HttpClient. */
    private static final class HttpSiteProbe implements SiteProbe {
        private final HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();

        @Override
        public ScanResult probe(String url) {
            long start = System.currentTimeMillis();
            long now = start;
            String time = TIME_FMT.format(Instant.ofEpochMilli(now));
            boolean https = url.toLowerCase().startsWith("https://");
            List<SiteFinding> findings = new ArrayList<>();
            int score = 100;

            try {
                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create(url))
                        .timeout(Duration.ofSeconds(6))
                        .header("User-Agent", "CyberShield-Monitor/1.0")
                        .GET()
                        .build();
                HttpResponse<Void> resp = client.send(req, HttpResponse.BodyHandlers.discarding());
                long latency = System.currentTimeMillis() - start;
                int status = resp.statusCode();
                HttpHeaders headers = resp.headers();

                if (!https) {
                    score -= 25;
                    findings.add(new SiteFinding(now, time, "SCAN", "HIGH",
                            "Insecure transport (HTTP without TLS)",
                            "Site uses plain http:// instead of https:// — credentials and sessions can be intercepted."));
                }
                if (status >= 500) {
                    score -= 30;
                    findings.add(new SiteFinding(now, time, "SCAN", "CRITICAL",
                            "Server error response (HTTP " + status + ")",
                            "Target returned HTTP " + status + ", indicating a server error or service disruption."));
                } else if (status == 403 || status == 401) {
                    score -= 5;
                    findings.add(new SiteFinding(now, time, "SCAN", "LOW",
                            "Access restricted (HTTP " + status + ")",
                            "Endpoint returned HTTP " + status + " during unauthenticated scan."));
                }

                if (https && headers.firstValue("Strict-Transport-Security").isEmpty()) {
                    score -= 10;
                    findings.add(new SiteFinding(now, time, "SCAN", "MEDIUM",
                            "Missing HSTS header (Strict-Transport-Security)",
                            "Browsers are not instructed to enforce HTTPS strictly on future visits."));
                }
                if (headers.firstValue("Content-Security-Policy").isEmpty()) {
                    score -= 15;
                    findings.add(new SiteFinding(now, time, "SCAN", "MEDIUM",
                            "Missing Content-Security-Policy (CSP)",
                            "No CSP header detected; XSS and script-injection blast radius is higher."));
                }
                if (headers.firstValue("X-Frame-Options").isEmpty()) {
                    score -= 10;
                    findings.add(new SiteFinding(now, time, "SCAN", "MEDIUM",
                            "Missing X-Frame-Options header",
                            "Page may be vulnerable to clickjacking inside third-party iframes."));
                }
                if (headers.firstValue("X-Content-Type-Options").isEmpty()) {
                    score -= 5;
                    findings.add(new SiteFinding(now, time, "SCAN", "LOW",
                            "Missing X-Content-Type-Options: nosniff",
                            "Browser MIME-type sniffing is not explicitly disabled."));
                }

                score = Math.max(0, Math.min(100, score));
                return new ScanResult(true, status, latency, https, score, findings, null);
            } catch (Exception e) {
                long latency = System.currentTimeMillis() - start;
                String err = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
                findings.add(new SiteFinding(now, time, "SCAN", "CRITICAL",
                        "Website unreachable",
                        "Connection failed: " + err));
                return new ScanResult(false, 0, latency, https, 20, findings, err);
            }
        }
    }
}
