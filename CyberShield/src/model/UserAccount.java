package model;

import service.PasswordUtil;

/** A registered user with PBKDF2WithHmacSHA256 password storage and time-based lock state. */
public class UserAccount {
    private final String username;
    private final String encodedHash;
    private long lockedUntil = 0;
    private int lockCount = 0;

    public UserAccount(String username, String password) {
        this.username = username;
        this.encodedHash = PasswordUtil.hashPassword(password);
    }

    public String getUsername() { return username; }
    public int getLockCount() { return lockCount; }

    public boolean checkPassword(String attempt) {
        return PasswordUtil.verifyPassword(attempt, encodedHash);
    }

    public boolean isLocked(long now) { return now < lockedUntil; }

    public long remainingLockMs(long now) { return Math.max(0, lockedUntil - now); }

    public void lock(long now, long durationMs) {
        lockedUntil = now + durationMs;
        lockCount++;
    }

    public void unlock() { lockedUntil = 0; }
}
