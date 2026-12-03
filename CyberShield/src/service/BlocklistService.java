package service;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/** Admin IP blocklist (ip -> reason). Blocked IPs are rejected before any password check. */
public class BlocklistService {
    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");

    private final Map<String, String> blocked = new LinkedHashMap<>();

    public static boolean isValidIpv4(String ip) { return ip != null && IPV4.matcher(ip).matches(); }

    /** @return true if the IP was newly blocked */
    public synchronized boolean block(String ip, String reason) {
        if (blocked.containsKey(ip)) return false;
        blocked.put(ip, reason);
        return true;
    }

    public synchronized boolean unblock(String ip) { return blocked.remove(ip) != null; }

    public synchronized boolean isBlocked(String ip) { return blocked.containsKey(ip); }

    public synchronized Map<String, String> snapshot() { return new LinkedHashMap<>(blocked); }

    public synchronized int size() { return blocked.size(); }

    public synchronized void clear() { blocked.clear(); }
}
