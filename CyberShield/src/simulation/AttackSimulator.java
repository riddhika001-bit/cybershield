package simulation;

import model.LoginResult;
import service.AuthService;

import java.util.ArrayList;
import java.util.List;

/**
 * Generates scripted attacks. It does not know about Swing: the GUI plays the attempts one by one
 * (so you can watch them), and SelfTest replays them instantly on simulated time.
 * All attacker IPs come from the documentation ranges (192.0.2.x, 198.51.100.x, 203.0.113.x).
 */
public class AttackSimulator {

    public enum Scenario {
        BRUTE_FORCE("Brute-force: one IP hammers 'admin'"),
        IP_ATTACK("IP attack: one IP sprays 3 accounts (password spraying)"),
        CREDENTIAL_STUFFING("Credential stuffing: one IP tries many usernames"),
        DISTRIBUTED("Distributed: many IPs attack 'riddhika'"),
        PASSWORD_GUESSED("Compromise: attacker finally guesses 'guest' password"),
        FULL_ASSAULT("Full assault: all of the above, back to back");

        private final String label;

        Scenario(String label) { this.label = label; }

        @Override
        public String toString() { return label; }
    }

    public record Attempt(String username, String password, String ip) {}

    private static final String[] WORDLIST = {
            "123456", "password", "qwerty", "letmein", "welcome1", "iloveyou",
            "abc12345", "admin@123", "P@ssw0rd", "dragon99", "monkey12", "sunshine1"
    };

    public List<Attempt> buildScenario(Scenario s) {
        List<Attempt> list = new ArrayList<>();
        switch (s) {
            case BRUTE_FORCE -> bruteForce(list);
            case IP_ATTACK -> ipAttack(list);
            case CREDENTIAL_STUFFING -> credentialStuffing(list);
            case DISTRIBUTED -> distributed(list);
            case PASSWORD_GUESSED -> passwordGuessed(list);
            case FULL_ASSAULT -> {
                distributed(list);
                credentialStuffing(list);
                passwordGuessed(list);
                bruteForce(list);
                ipAttack(list);
            }
        }
        return list;
    }

    /** Plays a whole scenario at once on simulated time: attempt i happens at startTime + i * stepMs. */
    public List<LoginResult> runInstant(Scenario s, AuthService auth, long startTime, long stepMs) {
        List<LoginResult> results = new ArrayList<>();
        long t = startTime;
        for (Attempt a : buildScenario(s)) {
            results.add(auth.attemptLogin(a.username(), a.password(), a.ip(), t));
            t += stepMs;
        }
        return results;
    }

    // ---- scenarios ----

    /** 8 guesses at one account from one IP. Expect: BRUTE_FORCE at guess 5, account locked, guesses 6-8 rejected. */
    private void bruteForce(List<Attempt> out) {
        for (int i = 0; i < 8; i++) out.add(new Attempt("admin", WORDLIST[i], "203.0.113.45"));
    }

    /** 12 guesses spread over 3 accounts (4 each, under the per-account limit). Expect: IP_ATTACK at guess 10, IP blocked. */
    private void ipAttack(List<Attempt> out) {
        String[] targets = {"john", "vivek", "guest"};
        for (int i = 0; i < 12; i++) out.add(new Attempt(targets[i % 3], WORDLIST[i], "198.51.100.23"));
    }

    /** One IP walks through a username list. Expect: USER_ENUMERATION at the 4th name, IP blocked. */
    private void credentialStuffing(List<Attempt> out) {
        String[] names = {"root", "admin", "test", "guest", "john", "vivek", "riddhika"};
        for (int i = 0; i < names.length; i++) out.add(new Attempt(names[i], WORDLIST[i], "192.0.2.77"));
    }

    /** 6 different IPs, one guess each. Expect: DISTRIBUTED_ATTACK at guess 4, account locked. */
    private void distributed(List<Attempt> out) {
        for (int i = 0; i < 6; i++) out.add(new Attempt("riddhika", WORDLIST[i], "203.0.113." + (11 + i)));
    }

    /** 3 wrong guesses, then the right password. Expect: SUSPICIOUS_SUCCESS. */
    private void passwordGuessed(List<Attempt> out) {
        for (int i = 0; i < 3; i++) out.add(new Attempt("guest", WORDLIST[i], "198.51.100.99"));
        out.add(new Attempt("guest", AuthService.DEMO_USERS.get("guest"), "198.51.100.99"));
    }
}
