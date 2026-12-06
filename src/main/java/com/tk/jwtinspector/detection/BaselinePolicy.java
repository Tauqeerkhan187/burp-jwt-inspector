package com.tk.jwtinspector.detection;

import java.util.Locale;

/**
 * Author: TK
 * Date: 30-11-2026
 * Purpose: Decides whether a proxied request is a good baseline for the
 * verification oracle, i.e. a page that accepted the real token. Only GETs
 * that returned a 2xx HTML or JSON response qualify, so static files (which
 * load with any token) and state-changing requests are never replayed.
 */

final class BaselinePolicy {

    private BaselinePolicy() {  }

    static boolean isGoodBaseline(String method, int status, String contentType) {
        if (!"GET".equalsIgnoreCase(method)) return false;
        if (status < 200 || status >= 300) return false;
        if (contentType == null) return false;
        String type = contentType.toLowerCase(Locale.ROOT);
        return type.contains("text/html") || type.contains("json");

    }
}
