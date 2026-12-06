package model;

import service.PasswordUtil;

/** A registered user with salted SHA-256 password storage and time-based lock state. */
public class UserAccount {
    private final String username;
    private final byte[] salt;
    private final byte[] passwordHash;
    private long lockedUntil = 0;
    private int lockCount = 0;

    public UserAccount(String username, String password) {
        this.username = username;
        this.salt = PasswordUtil.newSalt();
        this.passwordHash = PasswordUtil.hash(password, this.salt);
    }

    public String getUsername() { return username; }
    public int getLockCount() { return lockCount; }

    public boolean checkPassword(String attempt) {
        return PasswordUtil.verify(attempt, salt, passwordHash);
    }

    public boolean isLocked(long now) { return now < lockedUntil; }

    public long remainingLockMs(long now) { return Math.max(0, lockedUntil - now); }

    public void lock(long now, long durationMs) {
        lockedUntil = now + durationMs;
        lockCount++;
    }

    public void unlock() { lockedUntil = 0; }
}
