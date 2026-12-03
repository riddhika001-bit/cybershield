package model;

/** Severity buckets used everywhere (alerts, accounts, IPs). */
public enum ThreatLevel {
    LOW, MEDIUM, HIGH, CRITICAL;

    /** Maps a 0-100 risk score to a level. */
    public static ThreatLevel fromScore(int score) {
        if (score >= 80) return CRITICAL;
        if (score >= 50) return HIGH;
        if (score >= 25) return MEDIUM;
        return LOW;
    }
}
