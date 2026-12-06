package service;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Manages authentication, salted password hashes, role-based access control (ADMIN / ANALYST),
 * brute-force lockout, and HTTP session tokens for the CyberShield web dashboard.
 */
public class DashboardAuthService {

    public enum Role { ADMIN, ANALYST }

    public record DashboardUser(String username, Role role) {}
    public record Session(String token, String username, Role role, long expiresAt) {}
    public record LoginOutcome(boolean ok, String message, Session session) {}
    public record RegisterOutcome(boolean ok, String message, DashboardUser user) {}

    private static final long SESSION_TTL_MS = 12 * 60 * 60 * 1000L;
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final long LOCK_DURATION_MS = 30_000L;
    private static final Pattern USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9._-]{3,32}$");

    private static final class AccountRecord {
        final String username;
        final Role role;
        final byte[] salt;
        final byte[] hash;
        int failedAttempts = 0;
        long lockedUntil = 0;

        AccountRecord(String username, Role role, String password) {
            this.username = username;
            this.role = role;
            this.salt = PasswordUtil.newSalt();
            this.hash = PasswordUtil.hash(password, this.salt);
        }
    }

    private final Map<String, AccountRecord> accounts = new LinkedHashMap<>();
    private final Map<String, Session> sessions = new HashMap<>();

    public DashboardAuthService() {
        String customAdmin = System.getenv("CYBERSHIELD_ADMIN_USER");
        String customPass = System.getenv("CYBERSHIELD_ADMIN_PASS");
        if (customAdmin != null && !customAdmin.isBlank() && customPass != null && !customPass.isBlank()) {
            seed(customAdmin.trim().toLowerCase(), Role.ADMIN, customPass);
        }
        seed("admin", Role.ADMIN, AuthService.DEMO_USERS.get("admin"));
        seed("riddhika", Role.ADMIN, AuthService.DEMO_USERS.get("riddhika"));
        seed("vivek", Role.ANALYST, AuthService.DEMO_USERS.get("vivek"));
        seed("guest", Role.ANALYST, AuthService.DEMO_USERS.get("guest"));
        seed("john", Role.ANALYST, AuthService.DEMO_USERS.get("john"));
    }

    private void seed(String username, Role role, String password) {
        accounts.putIfAbsent(username, new AccountRecord(username, role, password));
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
        AccountRecord rec = new AccountRecord(username, Role.ANALYST, password);
        accounts.put(username, rec);
        return new RegisterOutcome(true, "Account '" + username + "' registered as ANALYST.",
                new DashboardUser(username, Role.ANALYST));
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

        if (!PasswordUtil.verify(password, rec.salt, rec.hash)) {
            rec.failedAttempts++;
            if (rec.failedAttempts >= MAX_FAILED_ATTEMPTS) {
                rec.lockedUntil = now + LOCK_DURATION_MS;
                rec.failedAttempts = 0;
                return new LoginOutcome(false,
                        "Account locked for " + (LOCK_DURATION_MS / 1000) + "s after repeated failed attempts.", null);
            }
            return new LoginOutcome(false, "Invalid username or password.", null);
        }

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

    private void purgeExpiredSessions(long now) {
        sessions.values().removeIf(s -> now >= s.expiresAt());
    }
}
