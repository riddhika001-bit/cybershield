package model;

/** A registered user. Lock state is time-based, so locks expire automatically. */
public class UserAccount {
    private final String username;
    private final String password;
    private long lockedUntil = 0;
    private int lockCount = 0;

    public UserAccount(String username, String password) {
        this.username = username;
        this.password = password;
    }

    public String getUsername() { return username; }
    public int getLockCount() { return lockCount; }

    public boolean checkPassword(String attempt) { return password.equals(attempt); }

    public boolean isLocked(long now) { return now < lockedUntil; }

    public long remainingLockMs(long now) { return Math.max(0, lockedUntil - now); }

    public void lock(long now, long durationMs) {
        lockedUntil = now + durationMs;
        lockCount++;
    }

    public void unlock() { lockedUntil = 0; }
}
