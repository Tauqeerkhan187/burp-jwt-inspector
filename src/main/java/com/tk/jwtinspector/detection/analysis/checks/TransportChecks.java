package com.tk.jwtinspector.detection.analysis.checks;

import com.tk.jwtinspector.detection.analysis.Finding;
import com.tk.jwtinspector.detection.analysis.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Author: TK
 * Date: 17-12-2026
 * Purpose: Checks HOW a token travels, which the token-content checks can't see:
 * a token cookie set without HttpOnly, Secure or a SameSite restriction, and a
 * token sent in a URL. Works on header and URL strings only (no Burp dependency),
 * and never puts the token itself into a finding's evidence.
 *
 * Not covered: tokens kept in the browser's localStorage or sessionStorage never
 * cross the network as storage, so a proxy can't see them.
 */

public final class TransportChecks {

    private TransportChecks() {  }

    /** Findings for a Set-Cookie header whose cookie value is a JWT. */
    public static List<Finding> forSetCookie(String setCookie) {
        if (setCookie == null || setCookie.isBlank()) {
            return List.of();
        }
        String[] parts = setCookie.split(";");
        int equals = parts[0].indexOf("=");
        String name = (equals >= 0 ? parts[0].substring(0, equals) : parts[0]).trim();

        boolean httpOnly = false;
        boolean secure = false;
        String sameSite = null;
        List<String> attributes = new ArrayList<>();
        for (int i = 1; i < parts.length; i++) {
            String attribute = parts[i].trim();
            if (attribute.isEmpty()) {
                continue;
            }
            attributes.add(attribute);
            String lower = attribute.toLowerCase(Locale.ROOT);
            if (lower.equals("httponly")) {
                httpOnly = true;
            }
            else if (lower.equals("secure")) {
                secure = true;
            }
            else if (lower.startsWith("samesite=")) {
                sameSite = attribute.substring("samesite=".length()).trim();
            }
        }

        String evidence = "Cookie `" + name + "`" + (attributes.isEmpty() ? " set with no attributes" : ": " + String.join("; ", attributes));
        
        List<Finding> findings = new ArrayList<>();
        if (!httpOnly) {
            findings.add(new Finding(Severity.MEDIUM,
                    "Token cookie without HttpOnly",
                    "The cookie carrying this token can be read by JavaScript. Any cross-site "
                            + "scripting (XSS) flaw on the site can then steal the token and with it "
                            + "the user's session.",
                    "Set the HttpOnly attribute on cookies that carry tokens.",
                    evidence));
        }

        if (!secure) {
            findings.add(new Finding(
                    Severity.MEDIUM,
                    "Token cookie without Secure",
                    "The cookie carrying this token may also be sent over plain HTTP, where anyone "
                            + "on the network path can read it.",
                    "Set the Secure attribute so the cookie is only sent over HTTPS.",
                    evidence));
        }

        if (sameSite == null || sameSite.equalsIgnoreCase("none")) {
            findings.add(new Finding(
                        Severity.LOW,
                sameSite == null ? "Token cookie without SameSite" : "Token cookie with SameSite=None",
                "Browsers may send this cookie with requests started by other sites, which "
                        + "makes cross-site request forgery (CSRF) easier. Without the attribute, "
                        + "behaviour depends on the browser's default.",
                    "Set SameSite=Lax or SameSite=Strict unless the token must be sent cross-site.",
                    evidence));
        }

        return findings;
    }

    /** Finding for a token sent in a URL. The token is masked in the evidence. */
    public static List<Finding> forUrl(String url, String rawToken) {
        if (url == null || rawToken == null || !url.contains(rawToken)) {
            return List.of();
        }
        return List.of(new Finding(
                    Severity.MEDIUM,
                "Token sent in the URL",
                "URLs end up in server and proxy logs, browser history and the Referer header "
                        + "sent to other sites, so a token in the URL leaks to places that were "
                        + "never meant to hold credentials.",
                "Send tokens in the Authorization header or in a cookie, never in the URL.",
                url.replace(rawToken, "<token>")));
    }
}
