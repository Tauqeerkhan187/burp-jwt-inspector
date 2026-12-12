package com.tk.jwtinspector.ui;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.tk.jwtinspector.detection.DetectedToken;

/**
 * Author: TK
 * Date: 26-11-2026
 * Purpose: Builds a copy of a captured request with a forged token in place of
 * the real one, and checks that a request pair is safe to give an automated
 * verdict on. Shared by Send to Repeater, Verify on server and sig2n key recovery.
 */
final class TokenSubstitution {

    private TokenSubstitution() { }

    /** Shown when a token has never been seen on a page that needs login. */
    static final String NO_BASELINE = "This token hasn't been seen on a page that needs login yet. "
        + "Open one with it in the browser (e.g. My account), then retry.";

    /**
     * Returns a copy of `original` with the JWT replaced wherever the request
     * carries it (headers, body, URL). If it carries it nowhere (e.g. the login
     * that issued it), puts it where a client would send it back. That guess is
     * only good enough for Repeater: Verify refuses it via whyNotVerifiable().
     */
    static HttpRequest withForgedToken(DetectedToken token, HttpRequest original, String forged) {
        String raw = token.rawToken();

        // 1. Replace the token wherever this request carries it. The request may not be
        //    the one the token was first seen on (Verify replays the latest page that
        //    accepted it), so look in the request rather than trusting token.source().
        HttpRequest result = original;
        boolean replaced = false;
        for (HttpHeader header : original.headers()) {
            if (header.value().contains(raw)) {
                result = result.withUpdatedHeader(header.name(), header.value().replace(raw, forged));
                replaced = true;
            }
        }
        String body = result.bodyToString();
        if (body.contains(raw)) {
            result = result.withBody(body.replace(raw, forged));
            replaced = true;
        }
        String path = result.path();
        if (path.contains(raw)) {
            result = result.withPath(path.replace(raw, forged));
            replaced = true;
        }
        if (replaced) {
            return result;
        }

        // 2. The request doesn't carry it: put it where the client would send it back.
        boolean fromServer = token.source() == DetectedToken.TokenSource.RESPONSE_HEADER
                || token.source() == DetectedToken.TokenSource.RESPONSE_BODY;
        if (fromServer) {
            String cookie = original.headerValue("Cookie");
            return cookie != null
                    ? original.withUpdatedHeader("Cookie", cookie + "; session=" + forged)
                    : original.withAddedHeader("Cookie", "session=" + forged);
        }
        return original.withAddedHeader("Authorization", "Bearer " + forged);
    }

    /**
     * Why an automated verdict on this pair would mean nothing, or null if it's fine.
     * The replayed request must really carry the real token (otherwise the forged one
     * was put in a guessed place), and the attack request must no longer carry it
     * (otherwise the server may accept the real token sent alongside the forged one).
     */
    static String whyNotVerifiable(String rawToken, HttpRequest original, HttpRequest attack) {
        if (!carries(original, rawToken)) {
            return "No captured request carries this token, so there's nothing to replay. "
                    + "Browse to a page that needs login, then retry.";
        }
        if (carries(attack, rawToken)) {
            return "The real token would still be sent along with the forged one, so a verdict would mean nothing.";
        }
        return null;
    }

    /** True if the request carries this token anywhere: a header, the body or the URL. */
    private static boolean carries(HttpRequest request, String rawToken) {
        for (HttpHeader header : request.headers()) {
            if (header.value().contains(rawToken)) {
                return true;
            }
        }
        return request.bodyToString().contains(rawToken) || request.path().contains(rawToken);
    }
}
