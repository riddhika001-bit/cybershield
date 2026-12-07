import dsa.SlidingWindow;
import model.LoginEvent;
import model.LoginResult;
import model.ThreatAlert;
import model.ThreatLevel;
import model.ThreatType;
import model.UserAccount;
import service.AuthService;
import service.DashboardAuthService;
import service.PasswordUtil;
import service.TwilioNotifier;
import service.WebhookNotifier;
import service.WebsiteMonitorService;
import simulation.AttackSimulator;
import simulation.AttackSimulator.Scenario;
import web.JsonUtil;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Plain-Java tests for the engine (no JUnit needed). Run: java -cp bin SelfTest
 * Uses simulated time, so it finishes instantly.
 */
public class SelfTest {
    private static final long T0 = 1_000_000L;
    private static int passed = 0, failed = 0;

    public static void main(String[] args) {
        slidingWindowExpiresOldEvents();
        bruteForceLocksAccountAndUnlocksLater();
        failuresOutsideWindowDoNotAccumulate();
        successResetsFailureCount();
        ipAttackBlocksIp();
        credentialStuffingBlocksIp();
        distributedAttackLocksAccount();
        passwordGuessedIsFlagged();
        manualBlocklistRejectsEvenCorrectPassword();
        healthScoreDropsUnderAttack();
        twilioNotifierFiltersAndFormatsAlerts();
        jsonParserHandlesNestedTwilioPayload();
        saltedPasswordHashingWorks();
        dashboardAuthSessionAndRbac();
        websiteMonitorIsolationScanAndIngest();
        securityHardeningSsrfAndIngestRateLimit();
        persistenceSurvivesRestart();
        scanFindingsDeduplicateAndWebhookNotifies();

        System.out.println("\n" + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    // ------------------------------------------------------------------

    static void slidingWindowExpiresOldEvents() {
        SlidingWindow w = new SlidingWindow(60_000);
        w.add(new LoginEvent("a", "1.1.1.1", LoginEvent.Outcome.WRONG_PASSWORD, 0));
        w.add(new LoginEvent("a", "1.1.1.1", LoginEvent.Outcome.WRONG_PASSWORD, 10_000));
        w.add(new LoginEvent("a", "2.2.2.2", LoginEvent.Outcome.WRONG_PASSWORD, 20_000));
        check("window holds 3 events at t=30s", w.size(30_000) == 3);
        check("distinct IPs counted", w.distinctIps(30_000) == 2);
        check("event at t=0 expires at t=65s", w.size(65_000) == 2);
        check("everything expires at t=100s", w.size(100_000) == 0);
    }

    static void bruteForceLocksAccountAndUnlocksLater() {
        AuthService auth = new AuthService();
        for (int i = 0; i < 5; i++) auth.attemptLogin("admin", "wrong" + i, "203.0.113.45", T0 + i * 1000L);
        check("BRUTE_FORCE alert after 5 failures", hasAlert(auth, ThreatType.BRUTE_FORCE));
        LoginResult r = auth.attemptLogin("admin", "admin123", "10.0.0.5", T0 + 6000);
        check("correct password is rejected while locked", r.getEvent().getOutcome() == LoginEvent.Outcome.ACCOUNT_LOCKED);
        r = auth.attemptLogin("admin", "admin123", "10.0.0.5", T0 + 40_000);
        check("lock expires after 30s", r.getEvent().isSuccess());
    }

    static void failuresOutsideWindowDoNotAccumulate() {
        AuthService auth = new AuthService();
        for (int i = 0; i < 6; i++) auth.attemptLogin("admin", "wrong" + i, "10.0.0.5", T0 + i * 61_000L);
        check("slow failures never trigger an alert", auth.getAlerts().isEmpty());
    }

    static void successResetsFailureCount() {
        AuthService auth = new AuthService();
        for (int i = 0; i < 3; i++) auth.attemptLogin("john", "bad" + i, "10.0.0.7", T0 + i * 1000L);
        auth.attemptLogin("john", "john123", "10.0.0.7", T0 + 4000);
        for (int i = 0; i < 3; i++) auth.attemptLogin("john", "bad" + i, "10.0.0.7", T0 + 5000 + i * 1000L);
        check("success clears the account history (no brute-force)", !hasAlert(auth, ThreatType.BRUTE_FORCE));
    }

    static void ipAttackBlocksIp() {
        AuthService auth = new AuthService();
        List<LoginResult> res = new AttackSimulator().runInstant(Scenario.IP_ATTACK, auth, T0, 1000);
        check("IP_ATTACK alert raised", hasAlert(auth, ThreatType.IP_ATTACK));
        check("attacker IP is auto-blocked", auth.isBlocked("198.51.100.23"));
        check("last attempt was rejected as IP_BLOCKED",
                res.get(res.size() - 1).getEvent().getOutcome() == LoginEvent.Outcome.IP_BLOCKED);
        check("no account was brute-forced (spraying stays under per-account limit)", !hasAlert(auth, ThreatType.BRUTE_FORCE));
    }

    static void credentialStuffingBlocksIp() {
        AuthService auth = new AuthService();
        new AttackSimulator().runInstant(Scenario.CREDENTIAL_STUFFING, auth, T0, 1000);
        check("USER_ENUMERATION alert raised", hasAlert(auth, ThreatType.USER_ENUMERATION));
        check("stuffing IP is auto-blocked", auth.isBlocked("192.0.2.77"));
    }

    static void distributedAttackLocksAccount() {
        AuthService auth = new AuthService();
        long last = T0 + 5 * 1000L;
        new AttackSimulator().runInstant(Scenario.DISTRIBUTED, auth, T0, 1000);
        check("DISTRIBUTED_ATTACK alert raised", hasAlert(auth, ThreatType.DISTRIBUTED_ATTACK));
        boolean locked = auth.accountStatuses(last).stream().anyMatch(a -> a.username().equals("riddhika") && a.locked());
        check("targeted account is locked", locked);
    }

    static void passwordGuessedIsFlagged() {
        AuthService auth = new AuthService();
        List<LoginResult> res = new AttackSimulator().runInstant(Scenario.PASSWORD_GUESSED, auth, T0, 1000);
        check("final guess succeeds", res.get(res.size() - 1).getEvent().isSuccess());
        check("SUSPICIOUS_SUCCESS alert raised", hasAlert(auth, ThreatType.SUSPICIOUS_SUCCESS));
    }

    static void manualBlocklistRejectsEvenCorrectPassword() {
        AuthService auth = new AuthService();
        auth.blockIp("10.9.9.9", "test");
        LoginResult r = auth.attemptLogin("admin", "admin123", "10.9.9.9", T0);
        check("blocked IP is rejected before password check", r.getEvent().getOutcome() == LoginEvent.Outcome.IP_BLOCKED);
    }

    static void healthScoreDropsUnderAttack() {
        AuthService auth = new AuthService();
        int before = auth.health(T0).score();
        new AttackSimulator().runInstant(Scenario.FULL_ASSAULT, auth, T0, 500);
        long now = T0 + 37 * 500L;
        int after = auth.health(now).score();
        check("health is 100 on a quiet system", before == 100);
        check("health drops during an attack (" + after + ")", after < 70);
        check("health recovers after the attack ends", auth.health(now + 300_000).score() > after);
        check("full assault raised all 5 threat types", allTypesRaised(auth));
    }

    static void twilioNotifierFiltersAndFormatsAlerts() {
        List<String> sent = new ArrayList<>();
        CountDownLatch latch = new CountDownLatch(1);
        TwilioNotifier notifier = new TwilioNotifier((cfg, body) -> {
            sent.add(body);
            latch.countDown();
            return "SM_MOCK_001";
        });
        notifier.configure("AC1234567890", "secret_tok", "whatsapp:+14155238886",
                "whatsapp:+919876543210", true, ThreatLevel.HIGH);

        AuthService auth = new AuthService();
        auth.addAlertListener(notifier::notifyAsync);

        // Low-level alert should be ignored when minLevel = HIGH
        ThreatAlert low = new ThreatAlert(T0, ThreatType.SUSPICIOUS_SUCCESS, ThreatLevel.LOW,
                "Account guest", 20, "low test", List.of());
        notifier.notifyAsync(low);

        // Brute force raises HIGH alert and triggers async send
        for (int i = 0; i < 5; i++) auth.attemptLogin("admin", "bad" + i, "203.0.113.45", T0 + i * 1000L);
        boolean delivered = false;
        try {
            delivered = latch.await(2, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        check("twilio sends HIGH+ alert asynchronously", delivered && sent.size() == 1);
        check("twilio formats alert with subject and action",
                !sent.isEmpty() && sent.get(0).contains("Account admin") && sent.get(0).contains("locked"));
        TwilioNotifier.DeliveryRecord testRec = notifier.sendTestAlert();
        check("twilio test alert succeeds via transport", "SENT".equals(testRec.status()) && "WhatsApp".equals(testRec.channel()));

        TwilioNotifier previewNotifier = new TwilioNotifier();
        TwilioNotifier.DeliveryRecord previewRec = previewNotifier.sendTestAlert();
        check("twilio preview mode works without credentials",
                "SIMULATED".equals(previewRec.status()) && previewRec.body().contains("CyberShield TEST"));
    }

    static void jsonParserHandlesNestedTwilioPayload() {
        String sample = "{\"sid\":\"SM999\",\"status\":\"queued\",\"num_segments\":\"1\","
                + "\"subresource_uris\":{\"media\":\"/2010-04-01/Media.json\"},\"tags\":[\"a\",\"b\"]}";
        Map<String, Object> parsed = JsonUtil.parseObject(sample);
        check("json parser extracts sid alongside nested objects", "SM999".equals(JsonUtil.str(parsed, "sid")));
    }

    static void saltedPasswordHashingWorks() {
        String h1 = PasswordUtil.hashPassword("Pass@123");
        String h2 = PasswordUtil.hashPassword("Pass@123");
        check("PBKDF2 hashes start with pbkdf2: and use distinct random salts",
                h1.startsWith("pbkdf2:") && h2.startsWith("pbkdf2:") && !h1.equals(h2));
        check("PasswordUtil verifies valid password in constant time",
                PasswordUtil.verifyPassword("Pass@123", h1));
        check("PasswordUtil rejects wrong password",
                !PasswordUtil.verifyPassword("WrongPass", h1));

        byte[] legacySalt = PasswordUtil.newSalt();
        byte[] legacyHash = PasswordUtil.legacySha256("Legacy@9", legacySalt);
        check("legacy SHA-256 verification remains compatible for migration",
                PasswordUtil.verifyLegacySha256("Legacy@9", legacySalt, legacyHash));

        UserAccount acc = new UserAccount("tester", "Pass@123");
        check("UserAccount verifies correct password via PBKDF2 hash", acc.checkPassword("Pass@123"));
        check("UserAccount rejects wrong password", !acc.checkPassword("WrongPass"));
    }

    static void dashboardAuthSessionAndRbac() {
        DashboardAuthService dash = new DashboardAuthService();
        check("demo USER accounts are not seeded in Real Mode", !dash.login("vivek", "vivek123", T0).ok());
        DashboardAuthService.LoginOutcome userLogin = dash.login("user", "user123", T0);
        check("common default user/user123 logs in with USER role",
                userLogin.ok() && userLogin.session().role() == DashboardAuthService.Role.USER);
        dash.ensureDemoUsersSeeded();
        check("demo USER accounts seed when Demo Mode enables", dash.login("vivek", "vivek123", T0).ok());

        DashboardAuthService.LoginOutcome adminLogin = dash.login("admin", "admin123", T0);
        check("admin logs in with ADMIN role",
                adminLogin.ok() && adminLogin.session().role() == DashboardAuthService.Role.ADMIN);
        check("session token authenticates before expiry",
                dash.authenticate(adminLogin.session().token(), T0 + 1000L) != null);

        dash.logout(adminLogin.session().token());
        check("session token invalidated after logout",
                dash.authenticate(adminLogin.session().token(), T0 + 2000L) == null);

        DashboardAuthService.RegisterOutcome reg = dash.register("user1", "Secret@99");
        check("new user registers with USER role",
                reg.ok() && reg.user().role() == DashboardAuthService.Role.USER);

        for (int i = 0; i < 5; i++) dash.login("user1", "wrong" + i, T0 + i * 100L);
        DashboardAuthService.LoginOutcome locked = dash.login("user1", "Secret@99", T0 + 1000L);
        check("dashboard auth locks after 5 failed attempts", !locked.ok());
    }

    static void websiteMonitorIsolationScanAndIngest() {
        WebsiteMonitorService monitor = new WebsiteMonitorService(url -> new WebsiteMonitorService.ScanResult(
                true, 200, 42, true, 85,
                List.of(new WebsiteMonitorService.SiteFinding(
                        T0, "12:00:00", "SCAN", "MEDIUM", "Missing CSP", "Add CSP header")),
                null
        ));

        WebsiteMonitorService.MonitoredSite s1 = monitor.addSite("vivek", "Vivek Shop", "https://vivek-shop.example.com");
        WebsiteMonitorService.MonitoredSite s2 = monitor.addSite("john", "John Blog", "https://john-blog.example.com");

        monitor.scanSite(s1.siteId, "vivek", false);
        check("user sees only their own websites",
                monitor.sitesForUser("vivek").size() == 1 && monitor.sitesForUser("john").size() == 1);
        check("admin sees all users' websites", monitor.allSites().size() == 2);

        boolean denied = false;
        try {
            monitor.scanSite(s1.siteId, "john", false);
        } catch (SecurityException expected) {
            denied = true;
        }
        check("other user cannot scan someone else's website", denied);

        for (int i = 0; i < 5; i++) {
            monitor.ingestExternalAttempt(s1.siteId, s1.ingestKey, "customer1", null, false, "203.0.113.55", T0 + i * 1000L);
        }
        check("external webhook ingest detects BRUTE_FORCE on user website",
                hasAlert(s1.siteAuth, ThreatType.BRUTE_FORCE));
        check("other user's website remains clean", s2.siteAuth.getAlerts().isEmpty());
    }

    static void securityHardeningSsrfAndIngestRateLimit() {
        check("SSRF filter rejects loopback 127.0.0.1", !WebsiteMonitorService.isSafeUrl("http://127.0.0.1:8080/api/state"));
        check("SSRF filter rejects localhost", !WebsiteMonitorService.isSafeUrl("http://localhost:8080/"));
        check("SSRF filter rejects private RFC1918", !WebsiteMonitorService.isSafeUrl("http://192.168.1.50/admin"));
        check("SSRF filter rejects cloud metadata link-local", !WebsiteMonitorService.isSafeUrl("http://169.254.169.254/latest/meta-data/"));
        check("SSRF filter rejects non-HTTP scheme", !WebsiteMonitorService.isSafeUrl("file:///etc/passwd"));
        check("SSRF filter allows public HTTPS URL", WebsiteMonitorService.isSafeUrl("https://example.com/login"));
        check("local target override allows localhost only when opted in",
                "http://localhost:3000/".equals(WebsiteMonitorService.normalizeAndValidateUrl("http://localhost:3000/", true)));

        WebsiteMonitorService monitor = new WebsiteMonitorService(url -> new WebsiteMonitorService.ScanResult(
                true, 200, 10, true, 90, List.of(), null));
        for (int i = 0; i < 5; i++) {
            check("ingest limiter allows attempt " + i, monitor.allowIngest("site-1", T0 + i * 100L, 5));
        }
        check("ingest limiter rejects 6th attempt in same 60s window", !monitor.allowIngest("site-1", T0 + 1000L, 5));
        check("ingest limiter resets after 60s window slides", monitor.allowIngest("site-1", T0 + 61_000L, 5));
    }

    static void persistenceSurvivesRestart() {
        try {
            Path tmpDir = Files.createTempDirectory("cybershield-test-");
            DashboardAuthService dash1 = new DashboardAuthService(tmpDir);
            dash1.register("realuser", "RealPass@1");
            dash1.changePassword("realuser", "RealPass@1", "RealPass@2");

            AuthService auth1 = new AuthService(tmpDir);
            check("demoMode defaults to false (Real Mode)", !auth1.getConfig().demoMode);
            auth1.blockIp("198.51.100.77", "Real abuse");
            auth1.getConfig().demoMode = true;
            auth1.saveConfig();

            WebsiteMonitorService mon1 = new WebsiteMonitorService(url -> new WebsiteMonitorService.ScanResult(
                    true, 200, 30, true, 95, List.of(), null), tmpDir);
            WebsiteMonitorService.MonitoredSite added = mon1.addSite("realuser", "Real Site", "https://real.example.com", "+919876543210");
            mon1.scanSite(added.siteId, "realuser", false);

            // Simulate server restart by loading fresh service instances from same tmpDir
            DashboardAuthService dash2 = new DashboardAuthService(tmpDir);
            check("registered user and changed password persist across restart",
                    dash2.login("realuser", "RealPass@2", T0).ok());

            AuthService auth2 = new AuthService(tmpDir);
            check("blocked IP and config persist across restart",
                    auth2.isBlocked("198.51.100.77") && auth2.getConfig().demoMode);

            WebsiteMonitorService mon2 = new WebsiteMonitorService(url -> new WebsiteMonitorService.ScanResult(
                    true, 200, 30, true, 95, List.of(), null), tmpDir);
            check("monitored websites and alertPhone persist across restart",
                    mon2.sitesForUser("realuser").size() == 1
                            && "+919876543210".equals(mon2.sitesForUser("realuser").get(0).alertPhone));
        } catch (Exception e) {
            check("persistence test failed: " + e.getMessage(), false);
        }
    }

    static void scanFindingsDeduplicateAndWebhookNotifies() {
        WebsiteMonitorService monitor = new WebsiteMonitorService(url -> new WebsiteMonitorService.ScanResult(
                true, 200, 25, true, 75,
                List.of(new WebsiteMonitorService.SiteFinding(
                        T0, "12:00:00", "SCAN", "HIGH", "TLS cert expiring soon", "20 days left")),
                null
        ));
        WebsiteMonitorService.MonitoredSite site = monitor.addSite("admin", "Test", "https://test.example.com");
        monitor.scanSite(site.siteId, "admin", true);
        monitor.scanSite(site.siteId, "admin", true);
        monitor.scanSite(site.siteId, "admin", true);
        check("repeated identical scan does not duplicate threatFeed entries", site.threatFeed.size() == 1);

        List<String> payloads = new ArrayList<>();
        CountDownLatch latch = new CountDownLatch(1);
        WebhookNotifier wh = new WebhookNotifier((url, json) -> {
            payloads.add(json);
            latch.countDown();
            return 200;
        });
        wh.configure("https://hooks.example.com/test", true, ThreatLevel.HIGH);

        ThreatAlert low = new ThreatAlert(T0, ThreatType.SUSPICIOUS_SUCCESS, ThreatLevel.LOW, "Account x", 20, "low", List.of());
        wh.notifyAsync(low);
        ThreatAlert high = new ThreatAlert(T0, ThreatType.BRUTE_FORCE, ThreatLevel.HIGH, "Account admin", 80, "5 failures", List.of());
        high.setAction("Locked 30s");
        wh.notifyAsync(high, "MySite");

        boolean fired = false;
        try {
            fired = latch.await(2, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        check("outbound webhook fires only on >= minLevel", fired && payloads.size() == 1);
        check("outbound webhook payload contains THREAT_ALERT and site source",
                !payloads.isEmpty() && payloads.get(0).contains("THREAT_ALERT") && payloads.get(0).contains("MySite"));
    }

    // ------------------------------------------------------------------

    private static boolean hasAlert(AuthService auth, ThreatType t) {
        for (ThreatAlert a : auth.getAlerts()) if (a.getType() == t) return true;
        return false;
    }

    private static boolean allTypesRaised(AuthService auth) {
        for (ThreatType t : ThreatType.values()) if (!hasAlert(auth, t)) return false;
        return true;
    }

    private static void check(String name, boolean ok) {
        if (ok) passed++; else failed++;
        System.out.println((ok ? "  PASS  " : "  FAIL  ") + name);
    }
}
