package service;

import dsa.LoginTracker;
import dsa.RiskCalculator;
import model.LoginEvent;
import model.LoginResult;
import model.ThreatAlert;
import model.ThreatLevel;
import model.ThreatType;
import model.TimelineEntry;
import model.UserAccount;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;

/**
 * The heart of the app: login flow + automatic security response.
 *
 *   1. blocklisted IP?        -> reject
 *   2. account locked?        -> reject
 *   3. password correct?      -> success (and check if it looks like a compromise)
 *   4. wrong password         -> record in sliding windows -> ThreatDetector -> lock account / block IP
 *
 * Every method that needs a clock takes `now` (epoch millis), so the same engine runs live in the GUI
 * and on simulated time in SelfTest.
 */
public class AuthService {

    /** Demo accounts (username -> password). Handy for testing and used by the attack simulator. */
    public static final Map<String, String> DEMO_USERS = new LinkedHashMap<>();
    static {
        DEMO_USERS.put("admin", "admin123");
        DEMO_USERS.put("riddhika", "riddhika123");
        DEMO_USERS.put("vivek", "vivek123");
        DEMO_USERS.put("guest", "guest123");
        DEMO_USERS.put("john", "john123");
    }

    private static final long ALERT_COOLDOWN_MS = 10_000;   // don't spam the same alert
    private static final long HEALTH_ALERT_WINDOW_MS = 120_000;

    // ---- read-only views for the GUI ----
    public record AccountStatus(String username, boolean locked, long remainingMs, int failures,
                                int distinctIps, int risk, ThreatLevel level, int timesLocked) {}

    public record IpStatus(String ip, int failures, int distinctUsers, int risk, ThreatLevel level, boolean blocked) {}

    public record HealthReport(int score, String label, List<String> lines) {}

    public record Stats(int attempts, int successes, int failures, int rejected,
                        int lockedNow, int blockedIps, int alerts) {}

    private final SecurityConfig config = new SecurityConfig();
    private final Map<String, UserAccount> users = new LinkedHashMap<>();
    private final LoginTracker tracker;
    private final ThreatDetector detector;
    private final BlocklistService blocklist = new BlocklistService();

    private final List<LoginEvent> eventLog = new ArrayList<>();
    private final List<ThreatAlert> alerts = new ArrayList<>();
    private final List<TimelineEntry> timeline = new ArrayList<>();
    private final Map<String, Long> lastAlertAt = new HashMap<>();
    private final List<Runnable> listeners = new ArrayList<>();
    private final List<Consumer<ThreatAlert>> alertListeners = new ArrayList<>();

    private final Path dataDir;
    private int totalAttempts, totalSuccess, totalFailed, totalRejected;

    public AuthService() {
        this(null);
    }

    public AuthService(Path dataDir) {
        this.dataDir = dataDir;
        for (Map.Entry<String, String> e : DEMO_USERS.entrySet()) {
            users.put(e.getKey(), new UserAccount(e.getKey(), e.getValue()));
        }
        tracker = new LoginTracker(config.windowMs);
        detector = new ThreatDetector(config, tracker);
        loadFromDisk();
    }

    // =====================================================================
    //  Login flow
    // =====================================================================

    public synchronized LoginResult attemptLogin(String rawUser, String password, String rawIp, long now) {
        String username = rawUser == null ? "" : rawUser.trim().toLowerCase();
        String ip = rawIp == null ? "" : rawIp.trim();
        totalAttempts++;
        tracker.purge(now);

        // 1) admin blocklist
        if (blocklist.isBlocked(ip)) {
            LoginEvent ev = new LoginEvent(username, ip, LoginEvent.Outcome.IP_BLOCKED, now);
            totalRejected++;
            logEvent(ev, TimelineEntry.Kind.LOGIN_REJECTED,
                    "IP " + ip + " is on the blocklist - request for '" + username + "' rejected");
            return finish(new LoginResult(ev, List.of(), "Access denied: this IP address is blocked.",
                    currentRisk(username, ip, now)));
        }

        // 2) temporarily locked account
        UserAccount acc = users.get(username);
        if (acc != null && acc.isLocked(now)) {
            LoginEvent ev = new LoginEvent(username, ip, LoginEvent.Outcome.ACCOUNT_LOCKED, now);
            totalRejected++;
            long secsLeft = (acc.remainingLockMs(now) + 999) / 1000;
            logEvent(ev, TimelineEntry.Kind.LOGIN_REJECTED,
                    "Account '" + username + "' is locked (" + secsLeft + "s left) - attempt from " + ip + " rejected");
            return finish(new LoginResult(ev, List.of(),
                    "Account temporarily locked. Try again in " + secsLeft + "s.", currentRisk(username, ip, now)));
        }

        // 3) correct password
        if (acc != null && acc.checkPassword(password == null ? "" : password)) {
            return recordSuccess(username, ip, now);
        }

        // 4) wrong password / unknown user -> feed the DSA engine
        LoginEvent.Outcome outcome = acc == null ? LoginEvent.Outcome.UNKNOWN_USER : LoginEvent.Outcome.WRONG_PASSWORD;
        return recordFailure(username, ip, acc, outcome, now);
    }

    /**
     * Records a login attempt forwarded from an external monitored website webhook
     * without requiring the site's plaintext password.
     */
    public synchronized LoginResult recordExternalAttempt(String rawUser, String rawIp, boolean success, long now) {
        String username = rawUser == null ? "" : rawUser.trim().toLowerCase();
        String ip = rawIp == null ? "" : rawIp.trim();
        totalAttempts++;
        tracker.purge(now);

        if (blocklist.isBlocked(ip)) {
            LoginEvent ev = new LoginEvent(username, ip, LoginEvent.Outcome.IP_BLOCKED, now);
            totalRejected++;
            logEvent(ev, TimelineEntry.Kind.LOGIN_REJECTED,
                    "IP " + ip + " is on the blocklist - request for '" + username + "' rejected");
            return finish(new LoginResult(ev, List.of(), "Access denied: this IP address is blocked.",
                    currentRisk(username, ip, now)));
        }

        UserAccount acc = users.computeIfAbsent(username, u -> new UserAccount(u, PasswordUtil.newToken()));
        if (acc.isLocked(now)) {
            LoginEvent ev = new LoginEvent(username, ip, LoginEvent.Outcome.ACCOUNT_LOCKED, now);
            totalRejected++;
            long secsLeft = (acc.remainingLockMs(now) + 999) / 1000;
            logEvent(ev, TimelineEntry.Kind.LOGIN_REJECTED,
                    "Account '" + username + "' is locked (" + secsLeft + "s left) - attempt from " + ip + " rejected");
            return finish(new LoginResult(ev, List.of(),
                    "Account temporarily locked. Try again in " + secsLeft + "s.", currentRisk(username, ip, now)));
        }

        if (success) {
            return recordSuccess(username, ip, now);
        }
        return recordFailure(username, ip, acc, LoginEvent.Outcome.WRONG_PASSWORD, now);
    }

    private LoginResult recordSuccess(String username, String ip, long now) {
        LoginEvent ev = new LoginEvent(username, ip, LoginEvent.Outcome.SUCCESS, now);
        ThreatAlert suspicious = detector.analyzeSuccess(ev, now);   // must run before the history is cleared
        tracker.clearUser(username);
        totalSuccess++;
        logEvent(ev, TimelineEntry.Kind.LOGIN_OK, "'" + username + "' logged in from " + ip);

        List<ThreatAlert> raised = new ArrayList<>();
        String msg = "Login successful. Welcome, " + username + "!";
        if (suspicious != null) {
            suspicious.setAction("Flagged for review - consider forcing a password reset");
            addAlert(suspicious, true);
            raised.add(suspicious);
            msg += " (flagged as suspicious: it followed several failed attempts)";
        }
        return finish(new LoginResult(ev, raised, msg, currentRisk(username, ip, now)));
    }

    private LoginResult recordFailure(String username, String ip, UserAccount acc,
                                      LoginEvent.Outcome outcome, long now) {
        LoginEvent ev = new LoginEvent(username, ip, outcome, now);
        totalFailed++;
        tracker.recordFailure(ev);
        logEvent(ev, TimelineEntry.Kind.LOGIN_FAIL,
                (outcome == LoginEvent.Outcome.UNKNOWN_USER ? "Unknown user '" : "Wrong password for '")
                        + username + "' from " + ip);

        List<ThreatAlert> raised = detector.analyzeFailure(ev, now);
        for (ThreatAlert a : raised) {
            boolean acted = respond(a, ev, acc, now);
            addAlert(a, acted);
        }

        String msg = "Invalid username or password.";
        if (acc != null && acc.isLocked(now)) {
            msg += " This account has been locked for " + config.lockDurationMs / 1000 + "s because of suspicious activity.";
        }
        if (blocklist.isBlocked(ip)) {
            msg += " Your IP address has been blocked.";
        }
        return finish(new LoginResult(ev, raised, msg, currentRisk(username, ip, now)));
    }

    /** Automatic response: lock the account or block the IP. Returns true if an action was taken. */
    private boolean respond(ThreatAlert a, LoginEvent e, UserAccount acc, long now) {
        ThreatType t = a.getType();
        if (t == ThreatType.BRUTE_FORCE || t == ThreatType.DISTRIBUTED_ATTACK) {
            if (acc != null && config.autoLock) {
                acc.lock(now, config.lockDurationMs);
                a.setAction("Account '" + acc.getUsername() + "' locked for " + config.lockDurationMs / 1000 + "s");
                return true;
            }
            if (acc == null && config.autoBlock) {
                blocklist.block(e.getIp(), "Brute-force on unknown account '" + e.getUsername() + "'");
                a.setAction("IP " + e.getIp() + " added to the blocklist");
                return true;
            }
            a.setAction("No automatic action (auto-lock is off)");
            return false;
        }
        if (t == ThreatType.IP_ATTACK || t == ThreatType.USER_ENUMERATION) {
            if (config.autoBlock) {
                if (blocklist.block(e.getIp(), t.getLabel() + " (auto-blocked)")) {
                    saveBlocklist();
                }
                a.setAction("IP " + e.getIp() + " added to the blocklist");
                return true;
            }
            a.setAction("No automatic action (auto-block is off)");
            return false;
        }
        return false;
    }

    private void addAlert(ThreatAlert a, boolean acted) {
        String key = a.getType() + "|" + a.getSubject();
        Long last = lastAlertAt.get(key);
        if (last != null && a.getTimestamp() - last < ALERT_COOLDOWN_MS) return;   // same alert was just raised
        lastAlertAt.put(key, a.getTimestamp());
        alerts.add(a);
        timeline.add(new TimelineEntry(a.getTimestamp(), TimelineEntry.Kind.ALERT, a.getLevel(),
                a.getType().getLabel() + " on " + a.getSubject() + " (risk " + a.getRiskScore() + "/100)"));
        if (acted) {
            timeline.add(new TimelineEntry(a.getTimestamp(), TimelineEntry.Kind.ACTION, null, a.getAction()));
        }
        persistAlert(a);
        for (Consumer<ThreatAlert> listener : alertListeners) {
            listener.accept(a);
        }
    }

    private void logEvent(LoginEvent ev, TimelineEntry.Kind kind, String text) {
        eventLog.add(ev);
        timeline.add(new TimelineEntry(ev.getTimestamp(), kind, null, text));
        persistEvent(ev, kind, text);
    }

    private LoginResult finish(LoginResult r) {
        fireChanged();
        return r;
    }

    private int currentRisk(String username, String ip, long now) {
        int u = RiskCalculator.userRisk(tracker.userFailures(username, now), tracker.userDistinctIps(username, now));
        int i = RiskCalculator.ipRisk(tracker.ipFailures(ip, now), tracker.ipDistinctUsers(ip, now));
        return Math.max(u, i);
    }

    // =====================================================================
    //  Admin actions
    // =====================================================================

    public synchronized boolean unlockAccount(String username) {
        long now = System.currentTimeMillis();
        UserAccount acc = users.get(username);
        if (acc == null || !acc.isLocked(now)) return false;
        acc.unlock();
        tracker.clearUser(username);
        timeline.add(new TimelineEntry(now, TimelineEntry.Kind.ACTION, null, "Admin unlocked account '" + username + "'"));
        fireChanged();
        return true;
    }

    public synchronized boolean blockIp(String ip, String reason) {
        boolean added = blocklist.block(ip, reason);
        if (added) {
            saveBlocklist();
            timeline.add(new TimelineEntry(System.currentTimeMillis(), TimelineEntry.Kind.ACTION, null,
                    "Admin blocked IP " + ip + " (" + reason + ")"));
            fireChanged();
        }
        return added;
    }

    public synchronized boolean unblockIp(String ip) {
        boolean removed = blocklist.unblock(ip);
        if (removed) {
            saveBlocklist();
            timeline.add(new TimelineEntry(System.currentTimeMillis(), TimelineEntry.Kind.ACTION, null,
                    "Admin removed IP " + ip + " from the blocklist"));
            fireChanged();
        }
        return removed;
    }

    /** Wipes logs, alerts, windows, locks and the blocklist (demo accounts stay). */
    public synchronized void reset() {
        eventLog.clear();
        alerts.clear();
        timeline.clear();
        lastAlertAt.clear();
        tracker.clearAll();
        blocklist.clear();
        for (UserAccount u : users.values()) u.unlock();
        totalAttempts = totalSuccess = totalFailed = totalRejected = 0;
        clearPersistedData();
        fireChanged();
    }

    public synchronized void saveConfig() {
        if (dataDir == null) return;
        Properties props = new Properties();
        props.setProperty("autoLock", String.valueOf(config.autoLock));
        props.setProperty("autoBlock", String.valueOf(config.autoBlock));
        props.setProperty("demoMode", String.valueOf(config.demoMode));
        try {
            Files.createDirectories(dataDir);
            try (OutputStream os = Files.newOutputStream(dataDir.resolve("config.properties"))) {
                props.store(os, "CyberShield SecurityConfig");
            }
        } catch (IOException ignored) {
            // keep running in memory
        }
    }

    private void saveBlocklist() {
        if (dataDir == null) return;
        List<String> lines = new ArrayList<>();
        for (Map.Entry<String, String> e : blocklist.snapshot().entrySet()) {
            lines.add(DataStore.enc(e.getKey()) + "|" + DataStore.enc(e.getValue()));
        }
        DataStore.writeLines(dataDir.resolve("blocklist.db"), lines);
    }

    private void persistEvent(LoginEvent ev, TimelineEntry.Kind kind, String text) {
        if (dataDir == null) return;
        DataStore.appendLine(dataDir.resolve("events.db"),
                ev.getTimestamp() + "|" + ev.getOutcome().name() + "|" + kind.name()
                        + "|" + DataStore.enc(ev.getUsername()) + "|" + DataStore.enc(ev.getIp())
                        + "|" + DataStore.enc(text));
    }

    private void persistAlert(ThreatAlert a) {
        if (dataDir == null) return;
        String joinedEvidence = String.join("\n", a.getEvidence());
        DataStore.appendLine(dataDir.resolve("alerts.db"),
                a.getTimestamp() + "|" + a.getType().name() + "|" + a.getLevel().name()
                        + "|" + a.getRiskScore()
                        + "|" + DataStore.enc(a.getSubject())
                        + "|" + DataStore.enc(a.getExplanation())
                        + "|" + DataStore.enc(a.getAction())
                        + "|" + DataStore.enc(joinedEvidence));
    }

    private void clearPersistedData() {
        if (dataDir == null) return;
        DataStore.writeLines(dataDir.resolve("blocklist.db"), List.of());
        DataStore.writeLines(dataDir.resolve("events.db"), List.of());
        DataStore.writeLines(dataDir.resolve("alerts.db"), List.of());
    }

    private void loadFromDisk() {
        if (dataDir == null) return;
        Path cfgFile = dataDir.resolve("config.properties");
        if (Files.isRegularFile(cfgFile)) {
            Properties props = new Properties();
            try (InputStream is = Files.newInputStream(cfgFile)) {
                props.load(is);
                config.autoLock = Boolean.parseBoolean(props.getProperty("autoLock", "true"));
                config.autoBlock = Boolean.parseBoolean(props.getProperty("autoBlock", "true"));
                config.demoMode = Boolean.parseBoolean(props.getProperty("demoMode", "false"));
            } catch (IOException ignored) {
                // use defaults
            }
        } else {
            String envDemo = System.getenv("CYBERSHIELD_DEMO_MODE");
            if (envDemo != null) config.demoMode = Boolean.parseBoolean(envDemo.trim());
        }

        for (String line : DataStore.readLines(dataDir.resolve("blocklist.db"))) {
            String[] p = line.split("\\|", 2);
            if (p.length == 2) {
                blocklist.block(DataStore.dec(p[0]), DataStore.dec(p[1]));
            }
        }

        long now = System.currentTimeMillis();
        for (String line : DataStore.readLines(dataDir.resolve("events.db"))) {
            String[] p = line.split("\\|", 6);
            if (p.length < 6) continue;
            try {
                long ts = Long.parseLong(p[0]);
                LoginEvent.Outcome outcome = LoginEvent.Outcome.valueOf(p[1]);
                TimelineEntry.Kind kind = TimelineEntry.Kind.valueOf(p[2]);
                String user = DataStore.dec(p[3]);
                String ip = DataStore.dec(p[4]);
                String text = DataStore.dec(p[5]);

                LoginEvent ev = new LoginEvent(user, ip, outcome, ts);
                eventLog.add(ev);
                timeline.add(new TimelineEntry(ts, kind, null, text));
                totalAttempts++;
                if (outcome == LoginEvent.Outcome.SUCCESS) totalSuccess++;
                else if (outcome == LoginEvent.Outcome.ACCOUNT_LOCKED || outcome == LoginEvent.Outcome.IP_BLOCKED) totalRejected++;
                else totalFailed++;

                if (ev.isCredentialFailure() && now - ts <= config.windowMs) {
                    tracker.recordFailure(ev);
                }
            } catch (Exception ignored) {
                // skip malformed event
            }
        }

        for (String line : DataStore.readLines(dataDir.resolve("alerts.db"))) {
            String[] p = line.split("\\|", 8);
            if (p.length < 8) continue;
            try {
                long ts = Long.parseLong(p[0]);
                ThreatType type = ThreatType.valueOf(p[1]);
                ThreatLevel level = ThreatLevel.valueOf(p[2]);
                int risk = Integer.parseInt(p[3]);
                String subject = DataStore.dec(p[4]);
                String explanation = DataStore.dec(p[5]);
                String action = DataStore.dec(p[6]);
                String rawEv = DataStore.dec(p[7]);
                List<String> evList = rawEv.isEmpty() ? List.of() : List.of(rawEv.split("\n"));
                ThreatAlert a = new ThreatAlert(ts, type, level, subject, risk, explanation, evList);
                a.setAction(action);
                alerts.add(a);
                timeline.add(new TimelineEntry(ts, TimelineEntry.Kind.ALERT, level,
                        type.getLabel() + " on " + subject + " (risk " + risk + "/100)"));
            } catch (Exception ignored) {
                // skip malformed alert
            }
        }
        timeline.sort(Comparator.comparingLong(TimelineEntry::getTimestamp));
    }

    // =====================================================================
    //  Read-only views
    // =====================================================================

    public synchronized List<AccountStatus> accountStatuses(long now) {
        List<AccountStatus> list = new ArrayList<>();
        for (UserAccount u : users.values()) {
            int failures = tracker.userFailures(u.getUsername(), now);
            int ips = tracker.userDistinctIps(u.getUsername(), now);
            int risk = RiskCalculator.userRisk(failures, ips);
            list.add(new AccountStatus(u.getUsername(), u.isLocked(now), u.remainingLockMs(now),
                    failures, ips, risk, ThreatLevel.fromScore(risk), u.getLockCount()));
        }
        return list;
    }

    public synchronized List<IpStatus> ipStatuses(long now) {
        Set<String> ips = new TreeSet<>(tracker.activeIps(now));
        ips.addAll(blocklist.snapshot().keySet());
        List<IpStatus> list = new ArrayList<>();
        for (String ip : ips) {
            int failures = tracker.ipFailures(ip, now);
            int distinct = tracker.ipDistinctUsers(ip, now);
            int risk = RiskCalculator.ipRisk(failures, distinct);
            list.add(new IpStatus(ip, failures, distinct, risk, ThreatLevel.fromScore(risk), blocklist.isBlocked(ip)));
        }
        list.sort(Comparator.comparingInt(IpStatus::risk).reversed());
        return list;
    }

    /**
     * Security health score (100 = perfect). Every penalty is listed so the number is explainable.
     * It recovers on its own as windows slide, locks expire and old alerts age out.
     */
    public synchronized HealthReport health(long now) {
        List<AccountStatus> accounts = accountStatuses(now);
        int maxRisk = accounts.stream().mapToInt(AccountStatus::risk).max().orElse(0);
        long lockedNow = accounts.stream().filter(AccountStatus::locked).count();
        long severeAlerts = alerts.stream()
                .filter(a -> now - a.getTimestamp() <= HEALTH_ALERT_WINDOW_MS)
                .filter(a -> a.getLevel().compareTo(ThreatLevel.HIGH) >= 0)
                .count();
        int windowFailures = tracker.totalFailures(now);

        int p1 = (int) Math.min(25, Math.round(maxRisk * 0.25));
        int p2 = (int) Math.min(15, lockedNow * 5);
        int p3 = (int) Math.min(30, severeAlerts * 6);
        int p4 = (int) Math.min(30, Math.round(windowFailures * 1.5));
        int score = RiskCalculator.clamp(100 - p1 - p2 - p3 - p4);

        String label = score >= 80 ? "SECURE" : score >= 50 ? "ELEVATED RISK" : "UNDER ATTACK";
        List<String> lines = new ArrayList<>();
        lines.add("Start: 100");
        lines.add("Highest account risk (" + maxRisk + "): -" + p1);
        lines.add("Locked accounts (" + lockedNow + "): -" + p2);
        lines.add("HIGH/CRITICAL alerts in last 2 min (" + severeAlerts + "): -" + p3);
        lines.add("Failed logins in window (" + windowFailures + "): -" + p4);
        return new HealthReport(score, label, lines);
    }

    public synchronized Stats stats(long now) {
        int lockedNow = (int) accountStatuses(now).stream().filter(AccountStatus::locked).count();
        return new Stats(totalAttempts, totalSuccess, totalFailed, totalRejected,
                lockedNow, blocklist.size(), alerts.size());
    }

    public synchronized List<LoginEvent> getEventLog() { return new ArrayList<>(eventLog); }
    public synchronized List<ThreatAlert> getAlerts() { return new ArrayList<>(alerts); }
    public synchronized List<TimelineEntry> getTimeline() { return new ArrayList<>(timeline); }
    public synchronized Map<String, String> getBlocklist() { return blocklist.snapshot(); }
    public synchronized boolean isBlocked(String ip) { return blocklist.isBlocked(ip); }
    public List<String> getUsernames() { return Collections.unmodifiableList(new ArrayList<>(users.keySet())); }
    public SecurityConfig getConfig() { return config; }

    /** The GUI registers here to repaint whenever anything changes. */
    public void addChangeListener(Runnable r) { listeners.add(r); }

    /** Registers a callback invoked whenever a non-suppressed ThreatAlert is added. */
    public void addAlertListener(Consumer<ThreatAlert> listener) { alertListeners.add(listener); }

    private void fireChanged() {
        for (Runnable r : listeners) r.run();
    }
}
