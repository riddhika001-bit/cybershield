package model;

/** One line in the attack replay timeline (a login, an alert, or an automatic/admin action). */
public class TimelineEntry {

    public enum Kind { LOGIN_OK, LOGIN_FAIL, LOGIN_REJECTED, ALERT, ACTION }

    private final long timestamp;
    private final Kind kind;
    private final ThreatLevel level;   // only set for ALERT entries
    private final String text;

    public TimelineEntry(long timestamp, Kind kind, ThreatLevel level, String text) {
        this.timestamp = timestamp;
        this.kind = kind;
        this.level = level;
        this.text = text;
    }

    public long getTimestamp() { return timestamp; }
    public Kind getKind() { return kind; }
    public ThreatLevel getLevel() { return level; }
    public String getText() { return text; }

    public String label() {
        return switch (kind) {
            case LOGIN_OK -> "LOGIN OK";
            case LOGIN_FAIL -> "FAILED";
            case LOGIN_REJECTED -> "REJECTED";
            case ALERT -> "ALERT " + level;
            case ACTION -> "ACTION";
        };
    }
}
