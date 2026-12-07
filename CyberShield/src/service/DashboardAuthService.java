package service;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Manages authentication, PBKDF2WithHmacSHA256 password hashes, role-based access control (ADMIN / USER),
 * brute-force lockout, and HTTP session tokens for the CyberShield web dashboard.
 */
public class DashboardAuthService {

    public enum Role { ADMIN, USER }

    public record DashboardUser(String username, Role role) {}
    public record AccountSummary(String username, Role role, int failedAttempts, boolean locked, long remainingMs) {}
    public record Session(String token, String username, Role role, long expiresAt) {}
    public record LoginOutcome(boolean ok, String message, Session session) {}
    public record RegisterOutcome(boolean ok, String message, DashboardUser user) {}
    public record PasswordChangeOutcome(boolean ok, String message) {}

    private static final long SESSION_TTL_MS = 12 * 60 * 60 * 1000L;
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final long LOCK_DURATION_MS = 30_000L;
    private static final Pattern USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9._-]{3,32}$");

    private static final class AccountRecord {
        final String username;
        final Role role;
        String encodedHash;
        byte[] legacySalt;
        byte[] legacyHash;
        int failedAttempts = 0;
        long lockedUntil = 0;

        AccountRecord(String username, Role role, String password) {
            this.username = username;
            this.role = role;
            this.encodedHash = PasswordUtil.hashPassword(password);
        }

        AccountRecord(String username, Role role, String encodedHash, boolean encoded) {
            this.username = username;
            this.role = role;
            this.encodedHash = encodedHash;
        }

        AccountRecord(String username, Role role, byte[] legacySalt, byte[] legacyHash) {
            this.username = username;
            this.role = role;
            this.legacySalt = legacySalt;
            this.legacyHash = legacyHash;
        }

        boolean verifyAndUpgrade(String attempt) {
            if (encodedHash != null) {
                return PasswordUtil.verifyPassword(attempt, encodedHash);
            }
            if (legacySalt != null && legacyHash != null && PasswordUtil.verifyLegacySha256(attempt, legacySalt, legacyHash)) {
                // Transparently upgrade legacy SHA-256 record to PBKDF2
                this.encodedHash = PasswordUtil.hashPassword(attempt);
                this.legacySalt = null;
                this.legacyHash = null;
                return true;
            }
            return false;
        }
    }

    private final Path usersFile;
    private final Map<String, AccountRecord> accounts = new LinkedHashMap<>();
    private final Map<String, Session> sessions = new HashMap<>();

    public DashboardAuthService() {
        this(null);
    }

    public DashboardAuthService(Path dataDir) {
        this.usersFile = dataDir == null ? null : dataDir.resolve("users.db");
        loadFromDisk();

        if (accounts.isEmpty()) {
            String customAdmin = System.getenv("CYBERSHIELD_ADMIN_USER");
            String customPass = System.getenv("CYBERSHIELD_ADMIN_PASS");
            if (customAdmin != null && !customAdmin.isBlank() && customPass != null && !customPass.isBlank()) {
                seed(customAdmin.trim().toLowerCase(), Role.ADMIN, customPass);
            }
            // In Real Mode, bootstrap primary admin accounts and the default common user account; extra demo users seed in Demo Mode.
            seed("admin", Role.ADMIN, AuthService.DEMO_USERS.get("admin"));
            seed("riddhika", Role.ADMIN, AuthService.DEMO_USERS.get("riddhika"));
            seed("user", Role.USER, "user123");
            if (Boolean.parseBoolean(System.getenv("CYBERSHIELD_DEMO_MODE"))) {
                seedDemoUsers();
            }
            saveToDisk();
        } else if (seedIfMissing("user", Role.USER, "user123")) {
            saveToDisk();
        }
    }

    /** Seeds optional demo USER accounts when Demo Mode is enabled for presentations. */
    public synchronized void ensureDemoUsersSeeded() {
        boolean changed = false;
        changed |= seedIfMissing("vivek", Role.USER, AuthService.DEMO_USERS.get("vivek"));
        changed |= seedIfMissing("guest", Role.USER, AuthService.DEMO_USERS.get("guest"));
        changed |= seedIfMissing("john", Role.USER, AuthService.DEMO_USERS.get("john"));
        if (changed) saveToDisk();
    }

    private void seedDemoUsers() {
        seed("vivek", Role.USER, AuthService.DEMO_USERS.get("vivek"));
        seed("guest", Role.USER, AuthService.DEMO_USERS.get("guest"));
        seed("john", Role.USER, AuthService.DEMO_USERS.get("john"));
    }

    private void seed(String username, Role role, String password) {
        accounts.putIfAbsent(username, new AccountRecord(username, role, password));
    }

    private boolean seedIfMissing(String username, Role role, String password) {
        if (accounts.containsKey(username)) return false;
        accounts.put(username, new AccountRecord(username, role, password));
        return true;
    }

    public synchronized RegisterOutcome register(String rawUsername, String password) {
        String username = rawUsername == null ? "" : rawUsername.trim().toLowerCase();
        if (!USERNAME_PATTERN.matcher(username).matches()) {
            return new RegisterOutcome(false,
                    "Username must be 3-32 characters (letters, digits, '.', '_', '-').", null);
        }
        if (password == null || password.length() < 6) {
            return new RegisterOutcome(false, "Password must be at least 6 characters long.", null);
        }
        if (accounts.containsKey(username)) {
            return new RegisterOutcome(false, "Username '" + username + "' is already registered.", null);
        }
        AccountRecord rec = new AccountRecord(username, Role.USER, password);
        accounts.put(username, rec);
        saveToDisk();
        return new RegisterOutcome(true, "Account '" + username + "' registered as USER.",
                new DashboardUser(username, Role.USER));
    }

    public synchronized PasswordChangeOutcome changePassword(String rawUsername, String currentPassword, String newPassword) {
        String username = rawUsername == null ? "" : rawUsername.trim().toLowerCase();
        AccountRecord rec = accounts.get(username);
        if (rec == null) {
            return new PasswordChangeOutcome(false, "Account not found.");
        }
        if (!rec.verifyAndUpgrade(currentPassword)) {
            return new PasswordChangeOutcome(false, "Current password is incorrect.");
        }
        if (newPassword == null || newPassword.length() < 6) {
            return new PasswordChangeOutcome(false, "New password must be at least 6 characters long.");
        }
        rec.encodedHash = PasswordUtil.hashPassword(newPassword);
        rec.legacySalt = null;
        rec.legacyHash = null;
        saveToDisk();
        return new PasswordChangeOutcome(true, "Password updated successfully.");
    }

    public synchronized LoginOutcome login(String rawUsername, String password, long now) {
        String username = rawUsername == null ? "" : rawUsername.trim().toLowerCase();
        if (username.isEmpty() || password == null || password.isEmpty()) {
            return new LoginOutcome(false, "Username and password are required.", null);
        }

        AccountRecord rec = accounts.get(username);
        if (rec == null) {
            return new LoginOutcome(false, "Invalid username or password.", null);
        }

        if (now < rec.lockedUntil) {
            long secsLeft = (rec.lockedUntil - now + 999) / 1000;
            return new LoginOutcome(false,
                    "Too many failed dashboard logins. Try again in " + secsLeft + "s.", null);
        }

        boolean wasLegacy = rec.encodedHash == null;
        if (!rec.verifyAndUpgrade(password)) {
            rec.failedAttempts++;
            if (rec.failedAttempts >= MAX_FAILED_ATTEMPTS) {
                rec.lockedUntil = now + LOCK_DURATION_MS;
                rec.failedAttempts = 0;
                return new LoginOutcome(false,
                        "Account locked for " + (LOCK_DURATION_MS / 1000) + "s after repeated failed attempts.", null);
            }
            return new LoginOutcome(false, "Invalid username or password.", null);
        }

        if (wasLegacy) saveToDisk();
        rec.failedAttempts = 0;
        rec.lockedUntil = 0;
        purgeExpiredSessions(now);
        String token = PasswordUtil.newToken();
        Session session = new Session(token, rec.username, rec.role, now + SESSION_TTL_MS);
        sessions.put(token, session);
        return new LoginOutcome(true, "Signed in as " + rec.username + " (" + rec.role + ").", session);
    }

    public synchronized Session authenticate(String token, long now) {
        if (token == null || token.isBlank()) return null;
        Session s = sessions.get(token);
        if (s == null) return null;
        if (now >= s.expiresAt()) {
            sessions.remove(token);
            return null;
        }
        return s;
    }

    public synchronized void logout(String token) {
        if (token != null) sessions.remove(token);
    }

    public synchronized List<DashboardUser> listUsers() {
        List<DashboardUser> list = new ArrayList<>();
        for (AccountRecord r : accounts.values()) {
            list.add(new DashboardUser(r.username, r.role));
        }
        return list;
    }

    public synchronized List<AccountSummary> accountSummaries(long now) {
        List<AccountSummary> list = new ArrayList<>();
        for (AccountRecord r : accounts.values()) {
            boolean locked = now < r.lockedUntil;
            long rem = locked ? (r.lockedUntil - now) : 0L;
            list.add(new AccountSummary(r.username, r.role, r.failedAttempts, locked, rem));
        }
        return list;
    }

    public synchronized boolean unlockAccount(String rawUsername) {
        String username = rawUsername == null ? "" : rawUsername.trim().toLowerCase();
        AccountRecord rec = accounts.get(username);
        if (rec == null) return false;
        boolean wasLocked = rec.lockedUntil > 0 || rec.failedAttempts > 0;
        rec.lockedUntil = 0;
        rec.failedAttempts = 0;
        return wasLocked;
    }

    private void purgeExpiredSessions(long now) {
        sessions.values().removeIf(s -> now >= s.expiresAt());
    }

    private void loadFromDisk() {
        if (usersFile == null) return;
        for (String line : DataStore.readLines(usersFile)) {
            if (line.isBlank()) continue;
            String[] parts = line.split("\\|");
            try {
                if (parts.length == 3) {
                    String username = DataStore.dec(parts[0]);
                    Role role = Role.valueOf(parts[1]);
                    String encoded = DataStore.dec(parts[2]);
                    accounts.put(username, new AccountRecord(username, role, encoded, true));
                } else if (parts.length == 4) {
                    String username = DataStore.dec(parts[0]);
                    Role role = Role.valueOf(parts[1]);
                    byte[] salt = Base64.getUrlDecoder().decode(parts[2]);
                    byte[] hash = Base64.getUrlDecoder().decode(parts[3]);
                    accounts.put(username, new AccountRecord(username, role, salt, hash));
                }
            } catch (Exception ignored) {
                // skip malformed record
            }
        }
    }

    private void saveToDisk() {
        if (usersFile == null) return;
        List<String> lines = new ArrayList<>(accounts.size());
        for (AccountRecord r : accounts.values()) {
            if (r.encodedHash != null) {
                lines.add(DataStore.enc(r.username) + "|" + r.role.name() + "|" + DataStore.enc(r.encodedHash));
            } else if (r.legacySalt != null && r.legacyHash != null) {
                lines.add(DataStore.enc(r.username)
                        + "|" + r.role.name()
                        + "|" + Base64.getUrlEncoder().withoutPadding().encodeToString(r.legacySalt)
                        + "|" + Base64.getUrlEncoder().withoutPadding().encodeToString(r.legacyHash));
            }
        }
        DataStore.writeLines(usersFile, lines);
    }
}
