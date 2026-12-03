package dsa;

/**
 * Turns window counts into a 0-100 risk score. The weights are plain constants so the score
 * is explainable: every failed login adds a fixed number of points, and spreading an attack
 * over several IPs (or several usernames) adds extra points.
 *
 *   account risk = failures * 12 + (distinct IPs - 1) * 12
 *   IP risk      = failures *  7 + (distinct usernames - 1) * 12
 *
 * Because the counts come from sliding windows, the score falls back to 0 by itself when the attack stops.
 */
public final class RiskCalculator {
    public static final int POINTS_PER_ACCOUNT_FAILURE = 12;
    public static final int POINTS_PER_EXTRA_IP = 12;
    public static final int POINTS_PER_IP_FAILURE = 7;
    public static final int POINTS_PER_EXTRA_USER = 12;

    private RiskCalculator() {}

    public static int userRisk(int failures, int distinctIps) {
        if (failures <= 0) return 0;
        return clamp(failures * POINTS_PER_ACCOUNT_FAILURE + Math.max(0, distinctIps - 1) * POINTS_PER_EXTRA_IP);
    }

    public static int ipRisk(int failures, int distinctUsers) {
        if (failures <= 0) return 0;
        return clamp(failures * POINTS_PER_IP_FAILURE + Math.max(0, distinctUsers - 1) * POINTS_PER_EXTRA_USER);
    }

    public static int clamp(int score) { return Math.max(0, Math.min(100, score)); }
}
