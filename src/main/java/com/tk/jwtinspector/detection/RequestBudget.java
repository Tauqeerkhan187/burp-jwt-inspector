package com.tk.jwtinspector.detection;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Author: TK
 * Date: 26-12-2026
 * Purpose: Caps how many requests the extension itself sends to each host
 * (Verify, key recovery, JWKS fetch), and remembers which hosts the user has
 * already agreed to send to. Passive scanning sends nothing and isn't counted.
 *
 * A mistyped target or a stuck loop can't flood a site: once a host's budget is
 * used up, nothing more is sent to it until the token list is cleared.
 * Thread-safe: key recovery takes from it on a background thread.
 */

public final class RequestBudget {

    public static final int DEFAULT_LIMIT = 60;

    private final int limit;
    private final Map<String, Integer> used = new HashMap<>();
    private final Set<String> confirmed = new HashSet<>();

    public RequestBudget() {
        this(DEFAULT_LIMIT);
    }

    RequestBudget(int limit) {
        this.limit = limit;
    }

    public int limit() {
        return limit;
    }

    /** Takes n requests from this host's budget if they all fit; otherwise takes nothing. */
    public synchronized boolean tryTake(String host, int n) {
        String key = key(host);
        int already = used.getOrDefault(key, 0);
        if (n <= 0 || already + n > limit) {
            return false;
        }
        used.put(key, already + n);
        return true;
    }

    public synchronized int remaining(String host) {
        return limit - used.getOrDefault(key(host), 0);
    }

    /** True once the user has agreed to send to this host without being asked again. */
    public synchronized boolean isConfirmed(String host) {
        return confirmed.contains(key(host));
    }

    public synchronized void confirm(String host) {
        confirmed.add(key(host));
    }

    /** Forgets all counts and confirmations. */
    public synchronized void reset() {
        used.clear();
        confirmed.clear();
    }

    // Hostnames are case-insensitive, and a trailing dot names the same host:
    // Example.test, example.test and example.test. share one budget.
    private static String key(String host) {
        if (host == null) {
            return "";
        }
        String key = host.toLowerCase(Locale.ROOT);
        while (key.endsWith(".")) {
            key = key.substring(0, key.length() - 1);
        }
        return key;
    }
}
