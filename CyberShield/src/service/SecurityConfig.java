package service;

/** All tunable thresholds in one place. Change a number here and the whole system adapts. */
public class SecurityConfig {
    public long windowMs = 60_000;            // sliding window length
    public int bruteForceThreshold = 5;       // failed logins on ONE account inside the window
    public int ipAttackThreshold = 10;        // failed logins from ONE ip inside the window
    public int enumerationThreshold = 4;      // different usernames tried by ONE ip
    public int distributedIps = 3;            // different ips attacking ONE account ...
    public int distributedFailures = 4;       // ... with at least this many failures in total
    public int suspiciousSuccessFailures = 3; // failures right before a successful login
    public long lockDurationMs = 30_000;      // temporary account lock
    public boolean autoLock = true;           // lock accounts automatically
    public boolean autoBlock = true;          // add attacking IPs to the blocklist automatically
    public boolean demoMode = false;          // optional presentation mode (Real Mode is default)

    public String summary() {
        return "Window " + windowMs / 1000 + "s  |  Brute-force: " + bruteForceThreshold + " failures/account"
                + "  |  IP attack: " + ipAttackThreshold + " failures/IP"
                + "  |  Enumeration: " + enumerationThreshold + " usernames/IP"
                + "  |  Distributed: " + distributedIps + "+ IPs & " + distributedFailures + "+ failures"
                + "  |  Lock: " + lockDurationMs / 1000 + "s";
    }
}
