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
import simulation.AttackSimulator;
import simulation.AttackSimulator.Scenario;
import web.JsonUtil;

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
        LoginResult r = auth.attemptLogin("admin", "Adm!n#2026", "10.0.0.5", T0 + 6000);
        check("correct password is rejected while locked", r.getEvent().getOutcome() == LoginEvent.Outcome.ACCOUNT_LOCKED);
        r = auth.attemptLogin("admin", "Adm!n#2026", "10.0.0.5", T0 + 40_000);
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
        auth.attemptLogin("john", "John$4567", "10.0.0.7", T0 + 4000);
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
        LoginResult r = auth.attemptLogin("admin", "Adm!n#2026", "10.9.9.9", T0);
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
    }

    static void jsonParserHandlesNestedTwilioPayload() {
        String sample = "{\"sid\":\"SM999\",\"status\":\"queued\",\"num_segments\":\"1\","
                + "\"subresource_uris\":{\"media\":\"/2010-04-01/Media.json\"},\"tags\":[\"a\",\"b\"]}";
        Map<String, Object> parsed = JsonUtil.parseObject(sample);
        check("json parser extracts sid alongside nested objects", "SM999".equals(JsonUtil.str(parsed, "sid")));
    }

    static void saltedPasswordHashingWorks() {
        byte[] s1 = PasswordUtil.newSalt();
        byte[] s2 = PasswordUtil.newSalt();
        byte[] h1 = PasswordUtil.hash("Pass@123", s1);
        byte[] h2 = PasswordUtil.hash("Pass@123", s2);
        check("different salts produce different SHA-256 hashes", !java.util.Arrays.equals(h1, h2));

        UserAccount acc = new UserAccount("tester", "Pass@123");
        check("UserAccount verifies correct password via salted hash", acc.checkPassword("Pass@123"));
        check("UserAccount rejects wrong password", !acc.checkPassword("WrongPass"));
    }

    static void dashboardAuthSessionAndRbac() {
        DashboardAuthService dash = new DashboardAuthService();
        DashboardAuthService.LoginOutcome adminLogin = dash.login("admin", "Adm!n#2026", T0);
        check("admin logs in with ADMIN role",
                adminLogin.ok() && adminLogin.session().role() == DashboardAuthService.Role.ADMIN);
        check("session token authenticates before expiry",
                dash.authenticate(adminLogin.session().token(), T0 + 1000L) != null);

        dash.logout(adminLogin.session().token());
        check("session token invalidated after logout",
                dash.authenticate(adminLogin.session().token(), T0 + 2000L) == null);

        DashboardAuthService.RegisterOutcome reg = dash.register("analyst1", "Secret@99");
        check("new user registers with ANALYST role",
                reg.ok() && reg.user().role() == DashboardAuthService.Role.ANALYST);

        for (int i = 0; i < 5; i++) dash.login("analyst1", "wrong" + i, T0 + i * 100L);
        DashboardAuthService.LoginOutcome locked = dash.login("analyst1", "Secret@99", T0 + 1000L);
        check("dashboard auth locks after 5 failed attempts", !locked.ok());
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
