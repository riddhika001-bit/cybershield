package service;

import dsa.SlidingWindow;
import model.LoginEvent;
import model.LoginResult;
import model.ThreatAlert;
import simulation.AttackSimulator;
import simulation.AttackSimulator.Scenario;

import javax.net.ssl.HttpsURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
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
 * Monitors user-submitted websites for real security posture issues (TLS certificate expiry, HTTPS,
 * security headers, cookie flags, server leakage, reachability) and ongoing login threats via
 * per-site AuthService DSA sliding windows and periodic background scanning.
 * When initialized with a data directory, websites and their threat feeds persist across restarts.
 */
public class WebsiteMonitorService {

    private static final int MAX_THREAT_FEED = 120;
    public static final int INGEST_MAX_PER_MIN = 120;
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
        public final AuthService siteAuth;
        private final Path feedFile;

        public boolean monitoringEnabled = true;
        public long lastCheckedAt = 0;
        public String reachability = "PENDING";
        public int httpStatus = 0;
        public long latencyMs = 0;
        public boolean httpsEnabled;
        public int scanScore = 100;
        public String webhookUrl = "";
        public List<SiteFinding> scanFindings = new ArrayList<>();
        public final List<SiteFinding> threatFeed = new ArrayList<>();

        MonitoredSite(String siteId, String ownerUsername, String name, String url,
                      String ingestKey, String alertPhone, long createdAt, Path siteDataDir) {
            this.siteId = siteId;
            this.ownerUsername = ownerUsername;
            this.name = name;
            this.url = url;
            this.ingestKey = ingestKey;
            this.alertPhone = alertPhone == null ? "" : alertPhone.trim();
            this.createdAt = createdAt;
            this.httpsEnabled = url.toLowerCase().startsWith("https://");
            this.siteAuth = new AuthService(siteDataDir);
            this.feedFile = siteDataDir == null ? null : siteDataDir.resolve("feed.db");
            loadFeed();
        }

        public synchronized void addFeedItem(SiteFinding f) {
            threatFeed.add(0, f);
            if (threatFeed.size() > MAX_THREAT_FEED) {
                threatFeed.remove(threatFeed.size() - 1);
            }
            saveFeed();
        }

        public synchronized int effectiveHealthScore(long now) {
            int loginScore = siteAuth.health(now).score();
            if ("PENDING".equals(reachability)) return loginScore;
            return Math.min(loginScore, scanScore);
        }

        private void loadFeed() {
            if (feedFile == null) return;
            for (String line : DataStore.readLines(feedFile)) {
                String[] p = line.split("\\|", 6);
                if (p.length < 6) continue;
                try {
                    long ts = Long.parseLong(p[0]);
                    threatFeed.add(new SiteFinding(ts, DataStore.dec(p[1]), DataStore.dec(p[2]),
                            DataStore.dec(p[3]), DataStore.dec(p[4]), DataStore.dec(p[5])));
                } catch (Exception ignored) {
                    // skip malformed line
                }
            }
        }

        private void saveFeed() {
            if (feedFile == null) return;
            List<String> lines = new ArrayList<>(threatFeed.size());
            for (SiteFinding f : threatFeed) {
                lines.add(f.timestamp() + "|" + DataStore.enc(f.time()) + "|" + DataStore.enc(f.source())
                        + "|" + DataStore.enc(f.severity()) + "|" + DataStore.enc(f.title())
                        + "|" + DataStore.enc(f.detail()));
            }
            DataStore.writeLines(feedFile, lines);
        }
    }

    private final SiteProbe probe;
    private final Path dataDir;
    private final AttackSimulator simulator = new AttackSimulator();
    private final Map<String, MonitoredSite> sites = new LinkedHashMap<>();
    private final Map<String, SlidingWindow> ingestWindows = new LinkedHashMap<>();
    private final List<BiConsumer<ThreatAlert, String>> globalAlertListeners = new ArrayList<>();
    private final List<Runnable> changeListeners = new ArrayList<>();
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "cybershield-site-monitor");
        t.setDaemon(true);
        return t;
    });
    private int nextId = 1;

    public WebsiteMonitorService() {
        this(new HttpSiteProbe(), null);
    }

    public WebsiteMonitorService(SiteProbe probe) {
        this(probe, null);
    }

    public WebsiteMonitorService(Path dataDir) {
        this(new HttpSiteProbe(), dataDir);
    }

    public WebsiteMonitorService(SiteProbe probe, Path dataDir) {
        this.probe = probe;
        this.dataDir = dataDir;
        loadFromDisk();
    }

    public void addGlobalAlertListener(BiConsumer<ThreatAlert, String> listener) {
        synchronized (globalAlertListeners) {
            globalAlertListeners.add(listener);
        }
    }

    public void addChangeListener(Runnable listener) {
        synchronized (changeListeners) {
            changeListeners.add(listener);
        }
    }

    private void fireChanged() {
        List<Runnable> copy;
        synchronized (changeListeners) {
            copy = new ArrayList<>(changeListeners);
        }
        for (Runnable r : copy) r.run();
    }

    /** Starts periodic background scanning so future website threats/outages are caught automatically. */
    public void startPeriodicMonitoring(long intervalSeconds) {
        scheduler.schedule(this::scanAllEnabledSites, 2, TimeUnit.SECONDS);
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

        MonitoredSite site = createSiteInstance(siteId, owner, name, cleanUrl, ingestKey, alertPhone, System.currentTimeMillis());
        sites.put(siteId, site);
        saveSitesIndex();
        fireChanged();
        return site;
    }

    private MonitoredSite createSiteInstance(String siteId, String owner, String name, String cleanUrl,
                                             String ingestKey, String alertPhone, long createdAt) {
        Path siteDataDir = dataDir == null ? null : dataDir.resolve("sites").resolve(siteId);
        MonitoredSite site = new MonitoredSite(siteId, owner, name, cleanUrl, ingestKey, alertPhone, createdAt, siteDataDir);
        site.siteAuth.addChangeListener(this::fireChanged);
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
        saveSitesIndex();
        fireChanged();
        return site.monitoringEnabled;
    }

    public synchronized void deleteSite(String siteId, String actorUsername, boolean isAdmin) {
        requireAccess(siteId, actorUsername, isAdmin);
        sites.remove(siteId);
        saveSitesIndex();
        fireChanged();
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
     * Sliding-window rate limiter per siteId (reuses dsa.SlidingWindow).
     * Returns true if the request is within maxPerMinute in the last 60 seconds.
     */
    public synchronized boolean allowIngest(String siteId, long now, int maxPerMinute) {
        SlidingWindow w = ingestWindows.computeIfAbsent(siteId, k -> new SlidingWindow(60_000L));
        int current = w.size(now);
        if (current >= maxPerMinute) {
            return false;
        }
        w.add(new LoginEvent("_ingest", siteId, LoginEvent.Outcome.SUCCESS, now));
        return true;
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
        java.util.Set<String> prevTitles = new java.util.HashSet<>();
        boolean hadPreviousFindings;
        synchronized (site) {
            prevReachability = site.reachability;
            hadPreviousFindings = !site.scanFindings.isEmpty();
            for (SiteFinding prev : site.scanFindings) prevTitles.add(prev.title());
            site.lastCheckedAt = now;
            site.reachability = result.reachable() ? "ONLINE" : "UNREACHABLE";
            site.httpStatus = result.httpStatus();
            site.latencyMs = result.latencyMs();
            site.httpsEnabled = result.httpsEnabled();
            site.scanScore = result.securityScore();
            site.scanFindings = new ArrayList<>(result.findings());
        }
        saveSitesIndex();

        boolean firstScan = "PENDING".equals(prevReachability) && site.threatFeed.isEmpty();
        if (!result.reachable()) {
            if (!"UNREACHABLE".equals(prevReachability)) {
                site.addFeedItem(new SiteFinding(
                        now, TIME_FMT.format(Instant.ofEpochMilli(now)), "SCAN", "CRITICAL",
                        "[" + site.name + "] Website unreachable / possible downtime",
                        result.errorMessage() == null ? "Failed to connect to " + site.url : result.errorMessage()
                ));
            }
        } else {
            if ("UNREACHABLE".equals(prevReachability)) {
                site.addFeedItem(new SiteFinding(
                        now, TIME_FMT.format(Instant.ofEpochMilli(now)), "SCAN", "LOW",
                        "[" + site.name + "] Website back online (HTTP " + result.httpStatus() + ")",
                        "Recovered reachability (" + result.latencyMs() + " ms)."
                ));
            }
            for (SiteFinding f : result.findings()) {
                boolean isNew = firstScan || (hadPreviousFindings && !prevTitles.contains(f.title()));
                if (isNew) {
                    site.addFeedItem(f);
                }
            }
            if (firstScan && result.findings().isEmpty()) {
                site.addFeedItem(new SiteFinding(
                        now, TIME_FMT.format(Instant.ofEpochMilli(now)), "SCAN", "LOW",
                        "[" + site.name + "] Security posture healthy (HTTP " + result.httpStatus() + ")",
                        "HTTPS, TLS certificate, and core security headers verified (" + result.latencyMs() + " ms)."
                ));
            }
        }
        fireChanged();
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

    private synchronized void saveSitesIndex() {
        if (dataDir == null) return;
        List<String> lines = new ArrayList<>(sites.size());
        for (MonitoredSite s : sites.values()) {
            lines.add(DataStore.enc(s.siteId)
                    + "|" + DataStore.enc(s.ownerUsername)
                    + "|" + DataStore.enc(s.name)
                    + "|" + DataStore.enc(s.url)
                    + "|" + DataStore.enc(s.ingestKey)
                    + "|" + DataStore.enc(s.alertPhone)
                    + "|" + s.monitoringEnabled
                    + "|" + s.createdAt
                    + "|" + s.lastCheckedAt
                    + "|" + DataStore.enc(s.reachability)
                    + "|" + s.httpStatus
                    + "|" + s.latencyMs
                    + "|" + s.scanScore);
        }
        DataStore.writeLines(dataDir.resolve("websites.db"), lines);
    }

    private void loadFromDisk() {
        if (dataDir == null) return;
        int maxNum = 0;
        for (String line : DataStore.readLines(dataDir.resolve("websites.db"))) {
            if (line.isBlank()) continue;
            String[] p = line.split("\\|", 13);
            if (p.length < 13) continue;
            try {
                String siteId = DataStore.dec(p[0]);
                String owner = DataStore.dec(p[1]);
                String name = DataStore.dec(p[2]);
                String url = DataStore.dec(p[3]);
                String ingestKey = DataStore.dec(p[4]);
                String alertPhone = DataStore.dec(p[5]);
                boolean monEnabled = Boolean.parseBoolean(p[6]);
                long createdAt = Long.parseLong(p[7]);
                long lastCheckedAt = Long.parseLong(p[8]);
                String reachability = DataStore.dec(p[9]);
                int httpStatus = Integer.parseInt(p[10]);
                long latencyMs = Long.parseLong(p[11]);
                int scanScore = Integer.parseInt(p[12]);

                MonitoredSite site = createSiteInstance(siteId, owner, name, url, ingestKey, alertPhone, createdAt);
                site.monitoringEnabled = monEnabled;
                site.lastCheckedAt = lastCheckedAt;
                site.reachability = reachability;
                site.httpStatus = httpStatus;
                site.latencyMs = latencyMs;
                site.scanScore = scanScore;
                sites.put(siteId, site);

                if (siteId.startsWith("site-")) {
                    try {
                        maxNum = Math.max(maxNum, Integer.parseInt(siteId.substring(5)));
                    } catch (NumberFormatException ignored) {
                        // ignore custom id
                    }
                }
            } catch (Exception ignored) {
                // skip malformed site entry
            }
        }
        nextId = Math.max(nextId, maxNum + 1);
    }

    public static String normalizeAndValidateUrl(String raw) {
        return normalizeAndValidateUrl(raw, Boolean.parseBoolean(System.getenv("CYBERSHIELD_ALLOW_LOCAL_TARGETS")));
    }

    public static String normalizeAndValidateUrl(String raw, boolean allowLocalTargets) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("Website URL is required.");
        }
        String candidate = raw.trim();
        String lower = candidate.toLowerCase();
        if (!lower.contains("://")) {
            int colon = candidate.indexOf(':');
            int slash = candidate.indexOf('/');
            if (colon > 0 && (slash < 0 || colon < slash)) {
                String afterColon = candidate.substring(colon + 1);
                if (!afterColon.matches("^\\d+(?:/.*)?$")) {
                    throw new IllegalArgumentException("Only http:// and https:// URLs are supported.");
                }
            }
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
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Website URL must include a valid domain or host.");
        }
        if (!allowLocalTargets && isForbiddenHostLiteral(host)) {
            throw new IllegalArgumentException("SSRF protection: private, loopback, or local addresses are not allowed.");
        }
        return uri.toString();
    }

    public static boolean isSafeUrl(String raw) {
        try {
            normalizeAndValidateUrl(raw, false);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public static boolean isSafeResolvedAddress(InetAddress addr) {
        if (addr.isAnyLocalAddress() || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress() || addr.isSiteLocalAddress()
                || addr.isMulticastAddress()) {
            return false;
        }
        byte[] b = addr.getAddress();
        if (b.length == 4) {
            int first = b[0] & 0xFF;
            int second = b[1] & 0xFF;
            if (first == 0 || first == 127 || first == 10) return false;
            if (first == 172 && second >= 16 && second <= 31) return false;
            if (first == 192 && second == 168) return false;
            if (first == 169 && second == 254) return false;
            // Carrier-grade NAT 100.64.0.0/10
            if (first == 100 && second >= 64 && second <= 127) return false;
        } else if (b.length == 16) {
            // IPv6 Unique Local fc00::/7
            if ((b[0] & 0xFE) == 0xFC) return false;
        }
        return true;
    }

    private static boolean isForbiddenHostLiteral(String host) {
        String h = host.toLowerCase();
        if (h.startsWith("[") && h.endsWith("]")) h = h.substring(1, h.length() - 1);
        if ("localhost".equals(h) || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) {
            return true;
        }
        if (isIpLiteral(h)) {
            try {
                return !isSafeResolvedAddress(InetAddress.getByName(h));
            } catch (Exception e) {
                return true;
            }
        }
        return false;
    }

    private static boolean isIpLiteral(String h) {
        return h.contains(":") || h.matches("^\\d{1,3}(\\.\\d{1,3}){3}$");
    }

    public static void verifyPublicHostDns(String host) throws Exception {
        if (Boolean.parseBoolean(System.getenv("CYBERSHIELD_ALLOW_LOCAL_TARGETS"))) return;
        if (isForbiddenHostLiteral(host)) {
            throw new SecurityException("SSRF protection: blocked private/local target host '" + host + "'.");
        }
        for (InetAddress addr : InetAddress.getAllByName(host)) {
            if (!isSafeResolvedAddress(addr)) {
                throw new SecurityException("SSRF protection: host '" + host + "' resolved to private/internal IP.");
            }
        }
    }

    /** Real HTTP security header, cookie flag, TLS certificate, and availability probe with SSRF protection. */
    private static final class HttpSiteProbe implements SiteProbe {
        private static final int MAX_REDIRECTS = 3;
        private final HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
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
                String currentUrl = url;
                HttpResponse<Void> resp = null;
                for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                    URI targetUri = URI.create(currentUrl);
                    verifyPublicHostDns(targetUri.getHost());
                    https = "https".equalsIgnoreCase(targetUri.getScheme());

                    HttpRequest req = HttpRequest.newBuilder()
                            .uri(targetUri)
                            .timeout(Duration.ofSeconds(6))
                            .header("User-Agent", "CyberShield-Monitor/1.0")
                            .GET()
                            .build();
                    resp = client.send(req, HttpResponse.BodyHandlers.discarding());
                    int code = resp.statusCode();
                    if (code >= 300 && code < 400 && resp.headers().firstValue("Location").isPresent()) {
                        if (hop == MAX_REDIRECTS) {
                            throw new SecurityException("Too many redirects (>" + MAX_REDIRECTS + ").");
                        }
                        URI nextUri = targetUri.resolve(resp.headers().firstValue("Location").get());
                        currentUrl = normalizeAndValidateUrl(nextUri.toString());
                        continue;
                    }
                    break;
                }

                long latency = System.currentTimeMillis() - start;
                int status = resp.statusCode();
                HttpHeaders headers = resp.headers();

                if (!https) {
                    score -= 25;
                    findings.add(new SiteFinding(now, time, "SCAN", "HIGH",
                            "Insecure transport (HTTP without TLS)",
                            "Site uses plain http:// instead of https:// — credentials and sessions can be intercepted."));
                } else {
                    score = inspectTlsCertificate(currentUrl, now, time, findings, score);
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

                for (String cookie : headers.allValues("Set-Cookie")) {
                    String lower = cookie.toLowerCase();
                    if (!lower.contains("httponly") || (https && !lower.contains("secure"))) {
                        score -= 8;
                        findings.add(new SiteFinding(now, time, "SCAN", "MEDIUM",
                                "Weak cookie security flags",
                                "Set-Cookie response is missing HttpOnly or Secure attributes."));
                        break;
                    }
                }

                if (headers.firstValue("X-Powered-By").isPresent()) {
                    score -= 5;
                    findings.add(new SiteFinding(now, time, "SCAN", "LOW",
                            "Technology stack exposed (X-Powered-By)",
                            "Header reveals '" + headers.firstValue("X-Powered-By").get() + "' to attackers."));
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

        private int inspectTlsCertificate(String urlStr, long now, String time, List<SiteFinding> findings, int score) {
            HttpsURLConnection conn = null;
            try {
                URL u = URI.create(urlStr).toURL();
                verifyPublicHostDns(u.getHost());
                conn = (HttpsURLConnection) u.openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(4000);
                conn.setReadTimeout(4000);
                conn.setRequestMethod("HEAD");
                conn.connect();
                Certificate[] certs = conn.getServerCertificates();
                if (certs.length > 0 && certs[0] instanceof X509Certificate x509) {
                    long daysLeft = (x509.getNotAfter().getTime() - now) / (24L * 60 * 60 * 1000L);
                    if (daysLeft < 0) {
                        score -= 35;
                        findings.add(new SiteFinding(now, time, "SCAN", "CRITICAL",
                                "TLS certificate expired",
                                "SSL certificate expired " + Math.abs(daysLeft) + " days ago."));
                    } else if (daysLeft <= 30) {
                        score -= 15;
                        findings.add(new SiteFinding(now, time, "SCAN", "HIGH",
                                "TLS certificate expiring soon (" + daysLeft + " days left)",
                                "Renew SSL certificate soon (Issuer: " + x509.getIssuerX500Principal().getName() + ")."));
                    }
                }
            } catch (Exception e) {
                score -= 20;
                findings.add(new SiteFinding(now, time, "SCAN", "HIGH",
                        "TLS handshake / certificate warning",
                        "Could not verify TLS certificate: " + e.getMessage()));
            } finally {
                if (conn != null) conn.disconnect();
            }
            return score;
        }
    }
}
