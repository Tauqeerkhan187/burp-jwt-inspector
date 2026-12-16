package com.tk.jwtinspector.detection;

import java.util.Locale;

/**
 * Author: TK
 * Date: 30-11-2026 
 * Purpose: Decides whether a proxied request is a good baseline for the
 * verification oracle: a page that accepted the real token, and that is safe
 * to send again. Only GETs that returned a 2xx HTML or JSON response qualify,
 * and never paths that suggest a state change (logout, delete, reset...), so
 * static files and state-changing requests are never replayed.
 */

final class BaselinePolicy {

    private BaselinePolicy() {  }

    // Paths that suggest a GET changes something: logging out, deleting, resetting,
    // confirming a single-use link... Never replayed automatically, even with a 2xx.

    private static final String[] STATE_CHANGING_WORDS = {
        "logout", "log-out", "signout", "sign-out", "delete", "remove", "destroy", "revoke",
        "reset", "cancel", "unsubscribe", "transfer", "checkout", "purchase", "approve",
        "confirm", "activate", "disable"
    };

    /**
     * False if the path (with its query) suggests the request changes state, e.g.
     * /admin/delete?username=carlos. Some apps do that with plain GETs, and the
     * oracle replays its request several times.
     */

    static boolean isSafeToReplay(String path) {
        if (path == null) return false;
        String lower = path.toLowerCase(Locale.ROOT);
        for (String word : STATE_CHANGING_WORDS) {
            if (lower.contains(word)) return false;
        }
        return true;

    }


    static boolean isGoodBaseline(String method, int status, String contentType) {
        if (!"GET".equalsIgnoreCase(method)) return false;
        if (status < 200 || status >= 300) return false;
        if (contentType == null) return false;
        String type = contentType.toLowerCase(Locale.ROOT);
        return type.contains("text/html") || type.contains("json");

    }
}
