package model;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/** One login attempt. Timestamp is epoch milliseconds so the engine can also run on simulated time. */
public class LoginEvent {

    public enum Outcome { SUCCESS, WRONG_PASSWORD, UNKNOWN_USER, ACCOUNT_LOCKED, IP_BLOCKED }

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    private final String username;
    private final String ip;
    private final Outcome outcome;
    private final long timestamp;

    public LoginEvent(String username, String ip, Outcome outcome, long timestamp) {
        this.username = username;
        this.ip = ip;
        this.outcome = outcome;
        this.timestamp = timestamp;
    }

    public String getUsername() { return username; }
    public String getIp() { return ip; }
    public Outcome getOutcome() { return outcome; }
    public long getTimestamp() { return timestamp; }

    public boolean isSuccess() { return outcome == Outcome.SUCCESS; }

    /** Only real credential failures feed the sliding windows (rejected requests do not). */
    public boolean isCredentialFailure() {
        return outcome == Outcome.WRONG_PASSWORD || outcome == Outcome.UNKNOWN_USER;
    }

    public String timeText() { return TIME_FMT.format(Instant.ofEpochMilli(timestamp)); }

    @Override
    public String toString() {
        return timeText() + " | user=" + username + " | ip=" + ip + " | " + outcome;
    }
}
