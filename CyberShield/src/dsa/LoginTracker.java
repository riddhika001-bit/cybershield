package dsa;

import model.LoginEvent;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The DSA engine: two HashMaps, each mapping a key to its own SlidingWindow.
 *   byUser : username -> recent failed logins for that account
 *   byIp   : ip       -> recent failed logins from that address
 * Lookups are O(1) on average, so a decision costs the same no matter how many users exist.
 */
public class LoginTracker {
    private final long windowMs;
    private final Map<String, SlidingWindow> byUser = new HashMap<>();
    private final Map<String, SlidingWindow> byIp = new HashMap<>();

    public LoginTracker(long windowMs) { this.windowMs = windowMs; }

    public void recordFailure(LoginEvent e) {
        byUser.computeIfAbsent(e.getUsername(), k -> new SlidingWindow(windowMs)).add(e);
        byIp.computeIfAbsent(e.getIp(), k -> new SlidingWindow(windowMs)).add(e);
    }

    /** A successful login resets that account's failure history. */
    public void clearUser(String username) {
        SlidingWindow w = byUser.get(username);
        if (w != null) w.clear();
    }

    // ---- per-account view ----
    public int userFailures(String user, long now) {
        SlidingWindow w = byUser.get(user);
        return w == null ? 0 : w.size(now);
    }

    public int userDistinctIps(String user, long now) {
        SlidingWindow w = byUser.get(user);
        return w == null ? 0 : w.distinctIps(now);
    }

    public List<LoginEvent> userEvents(String user, long now) {
        SlidingWindow w = byUser.get(user);
        return w == null ? List.of() : w.snapshot(now);
    }

    // ---- per-IP view ----
    public int ipFailures(String ip, long now) {
        SlidingWindow w = byIp.get(ip);
        return w == null ? 0 : w.size(now);
    }

    public int ipDistinctUsers(String ip, long now) {
        SlidingWindow w = byIp.get(ip);
        return w == null ? 0 : w.distinctUsers(now);
    }

    public List<LoginEvent> ipEvents(String ip, long now) {
        SlidingWindow w = byIp.get(ip);
        return w == null ? List.of() : w.snapshot(now);
    }

    // ---- global view ----
    public Set<String> activeIps(long now) {
        purge(now);
        return new TreeSet<>(byIp.keySet());
    }

    public int totalFailures(long now) {
        purge(now);
        int total = 0;
        for (SlidingWindow w : byIp.values()) total += w.size(now);
        return total;
    }

    /** Removes empty windows so random usernames or IPs cannot make the maps grow forever. */
    public void purge(long now) {
        byUser.values().removeIf(w -> w.isEmpty(now));
        byIp.values().removeIf(w -> w.isEmpty(now));
    }

    public void clearAll() {
        byUser.clear();
        byIp.clear();
    }
}
