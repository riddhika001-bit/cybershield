package dsa;

import model.LoginEvent;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Time-based sliding window built on a Queue (ArrayDeque).
 *
 * New events are added at the tail; expired events are popped from the head.
 * Every event is added once and removed once, so the amortized cost per event is O(1).
 * Events must be added in non-decreasing timestamp order (true for real time and for the simulator).
 */
public class SlidingWindow {
    private final Deque<LoginEvent> queue = new ArrayDeque<>();
    private final long windowMs;

    public SlidingWindow(long windowMs) { this.windowMs = windowMs; }

    public void add(LoginEvent e) { queue.addLast(e); }

    /** Drops every event that is older than the window. The window is (now - windowMs, now]. */
    public void evict(long now) {
        while (!queue.isEmpty() && now - queue.peekFirst().getTimestamp() >= windowMs) {
            queue.pollFirst();
        }
    }

    public int size(long now) {
        evict(now);
        return queue.size();
    }

    public boolean isEmpty(long now) { return size(now) == 0; }

    public int distinctIps(long now) {
        evict(now);
        Set<String> ips = new HashSet<>();
        for (LoginEvent e : queue) ips.add(e.getIp());
        return ips.size();
    }

    public int distinctUsers(long now) {
        evict(now);
        Set<String> users = new HashSet<>();
        for (LoginEvent e : queue) users.add(e.getUsername());
        return users.size();
    }

    /** Copy of the events currently inside the window (oldest first) - used as evidence in alerts. */
    public List<LoginEvent> snapshot(long now) {
        evict(now);
        return new ArrayList<>(queue);
    }

    public void clear() { queue.clear(); }
}
