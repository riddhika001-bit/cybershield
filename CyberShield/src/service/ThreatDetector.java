package service;

import dsa.LoginTracker;
import dsa.RiskCalculator;
import model.LoginEvent;
import model.ThreatAlert;
import model.ThreatLevel;
import model.ThreatType;

import java.util.ArrayList;
import java.util.List;

/**
 * Threat Intelligence module. It only DECIDES (and explains); it never changes system state.
 * Every alert carries a plain-English explanation plus the events that triggered it.
 */
public class ThreatDetector {
    private static final int MAX_EVIDENCE = 12;

    private final SecurityConfig cfg;
    private final LoginTracker tracker;

    public ThreatDetector(SecurityConfig cfg, LoginTracker tracker) {
        this.cfg = cfg;
        this.tracker = tracker;
    }

    /** Called right after a failed login has been recorded in the tracker. */
    public List<ThreatAlert> analyzeFailure(LoginEvent e, long now) {
        String user = e.getUsername();
        String ip = e.getIp();
        int uFail = tracker.userFailures(user, now);
        int uIps = tracker.userDistinctIps(user, now);
        int iFail = tracker.ipFailures(ip, now);
        int iUsers = tracker.ipDistinctUsers(ip, now);
        int uRisk = RiskCalculator.userRisk(uFail, uIps);
        int iRisk = RiskCalculator.ipRisk(iFail, iUsers);
        long secs = cfg.windowMs / 1000;
        List<ThreatAlert> out = new ArrayList<>();

        // ---- account-level patterns ----
        if (uIps >= cfg.distributedIps && uFail >= cfg.distributedFailures) {
            out.add(new ThreatAlert(e.getTimestamp(), ThreatType.DISTRIBUTED_ATTACK, ThreatLevel.fromScore(uRisk),
                    "Account " + user, uRisk,
                    uFail + " failed logins on '" + user + "' came from " + uIps + " different IP addresses within "
                            + secs + "s (rule: " + cfg.distributedIps + "+ IPs and " + cfg.distributedFailures
                            + "+ failures). One account attacked from many places at once is a botnet-style attack. "
                            + "Risk " + uRisk + " = " + uFail + " failures x " + RiskCalculator.POINTS_PER_ACCOUNT_FAILURE
                            + " + " + (uIps - 1) + " extra IPs x " + RiskCalculator.POINTS_PER_EXTRA_IP + ".",
                    evidence(tracker.userEvents(user, now))));
        } else if (uFail >= cfg.bruteForceThreshold) {
            out.add(new ThreatAlert(e.getTimestamp(), ThreatType.BRUTE_FORCE, ThreatLevel.fromScore(uRisk),
                    "Account " + user, uRisk,
                    uFail + " failed logins on '" + user + "' within " + secs + "s (rule: "
                            + cfg.bruteForceThreshold + " failures). A human rarely mistypes a password this often, "
                            + "so someone is probably guessing it. Risk " + uRisk + " = " + uFail + " failures x "
                            + RiskCalculator.POINTS_PER_ACCOUNT_FAILURE + ".",
                    evidence(tracker.userEvents(user, now))));
        }

        // ---- IP-level patterns ----
        if (iUsers >= cfg.enumerationThreshold) {
            out.add(new ThreatAlert(e.getTimestamp(), ThreatType.USER_ENUMERATION, ThreatLevel.fromScore(iRisk),
                    "IP " + ip, iRisk,
                    "IP " + ip + " tried " + iUsers + " different usernames within " + secs + "s (rule: "
                            + cfg.enumerationThreshold + " usernames). This is credential stuffing / account "
                            + "enumeration. Risk " + iRisk + " = " + iFail + " failures x "
                            + RiskCalculator.POINTS_PER_IP_FAILURE + " + " + (iUsers - 1) + " extra usernames x "
                            + RiskCalculator.POINTS_PER_EXTRA_USER + ".",
                    evidence(tracker.ipEvents(ip, now))));
        } else if (iFail >= cfg.ipAttackThreshold) {
            out.add(new ThreatAlert(e.getTimestamp(), ThreatType.IP_ATTACK, ThreatLevel.fromScore(iRisk),
                    "IP " + ip, iRisk,
                    "IP " + ip + " made " + iFail + " failed logins across " + iUsers + " accounts within " + secs
                            + "s (rule: " + cfg.ipAttackThreshold + " failures per IP). It stays under the "
                            + "per-account limit on purpose, which is typical for password spraying. Risk " + iRisk
                            + " = " + iFail + " failures x " + RiskCalculator.POINTS_PER_IP_FAILURE + " + "
                            + (iUsers - 1) + " extra usernames x " + RiskCalculator.POINTS_PER_EXTRA_USER + ".",
                    evidence(tracker.ipEvents(ip, now))));
        }
        return out;
    }

    /** Called for a successful login BEFORE the account's failure history is cleared. */
    public ThreatAlert analyzeSuccess(LoginEvent e, long now) {
        int uFail = tracker.userFailures(e.getUsername(), now);
        int iFail = tracker.ipFailures(e.getIp(), now);
        if (uFail < cfg.suspiciousSuccessFailures && iFail < cfg.suspiciousSuccessFailures) return null;

        int uRisk = RiskCalculator.userRisk(uFail, tracker.userDistinctIps(e.getUsername(), now));
        int iRisk = RiskCalculator.ipRisk(iFail, tracker.ipDistinctUsers(e.getIp(), now));
        int risk = Math.max(60, Math.max(uRisk, iRisk)); // a success after failures is at least HIGH
        List<LoginEvent> events = uFail >= iFail ? tracker.userEvents(e.getUsername(), now)
                                                 : tracker.ipEvents(e.getIp(), now);
        return new ThreatAlert(e.getTimestamp(), ThreatType.SUSPICIOUS_SUCCESS, ThreatLevel.fromScore(risk),
                "Account " + e.getUsername(), risk,
                "Login for '" + e.getUsername() + "' from " + e.getIp() + " succeeded right after " + uFail
                        + " failed attempts on the account and " + iFail + " from this IP within "
                        + cfg.windowMs / 1000 + "s. The attacker may have just guessed the password, so the "
                        + "account should be reviewed.",
                evidence(events));
    }

    private static List<String> evidence(List<LoginEvent> events) {
        List<String> lines = new ArrayList<>();
        int from = Math.max(0, events.size() - MAX_EVIDENCE);
        for (int i = from; i < events.size(); i++) lines.add(events.get(i).toString());
        return lines;
    }
}
