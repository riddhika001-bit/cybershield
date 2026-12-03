import dsa.SlidingWindow;
import model.LoginEvent;
import model.LoginResult;
import model.ThreatAlert;
import model.ThreatType;
import service.AuthService;
import simulation.AttackSimulator;
import simulation.AttackSimulator.Scenario;

import java.util.List;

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
