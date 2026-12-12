package com.tk.jwtinspector.detection;

import org.junit.jupiter.api.Test;

import java.util.List;

import java.time.Duration;

import java.nio.charset.StandardCharsets;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 18-11-2026
 * Purpose: Tests for JWTDetector — the passive scanner that finds JWT-shaped,
 * structurally-valid tokens in arbitrary text (headers, cookies, bodies) and
 * normalizes Bearer-prefixed values.
 */
class JWTDetectorTest {

    private static final String JWT =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
          + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
          + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    private final JWTDetector detector = new JWTDetector();

    @Test
    void isJWT_recognizesValidToken() {
        assertTrue(detector.isJWT(JWT));
    }

    @Test
    void isJWT_stripsBearerPrefix() {
        assertTrue(detector.isJWT("Bearer " + JWT));
    }

    @Test
    void isJWT_rejectsNonToken() {
        assertFalse(detector.isJWT("just.some.text"));
        assertFalse(detector.isJWT(null));
    }

    @Test
    void findTokens_extractsFromCookieHeader() {
        List<String> found = detector.findTokens("session=" + JWT + "; theme=dark");
        assertEquals(1, found.size());
        assertEquals(JWT, found.get(0));
    }

    @Test
    void findTokens_emptyWhenNonePresent() {
        assertTrue(detector.findTokens("nothing here but words").isEmpty());
    }

    @Test
    void normalize_stripsBearerAndTrims() {
        assertEquals(JWT, JWTDetector.normalize("  Bearer " + JWT + "  "));
    }

    @Test
    void findTokens_stillFindsTokensAfterCommonDelimiters() {
        // The linear-time pattern only matches tokens that don't follow another base64url
        // character. Real tokens always follow a delimiter; check the usual places.
        for (String text : List.of(
                "Authorization: Bearer " + JWT,
                "{\"access_token\":\"" + JWT + "\"}",
                "/callback?token=" + JWT + "&state=x",
                "session=" + JWT)) {
            assertEquals(List.of(JWT), detector.findTokens(text), text);
        }
    }

    @Test
    void findTokens_hostileInput_isScannedInLinearTime() {
        // Security review (TK-01 / JWT-01): "eyJ" repeated with no dots made the old pattern
        // restart at every "eyJ" and rescan to the end; 128 KB took 18 s. 1 MB must now be fast.
        String hostile = "eyJ".repeat(350_000);   // about 1 MB, no dots
        assertTimeoutPreemptively(Duration.ofSeconds(2), () ->
                assertTrue(detector.findTokens(hostile).isEmpty()));
    }

        /** A small structurally valid token; n makes each one distinct. */
    private static String tokenNumber(int n) {
        String payload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(("{\"n\":" + n + "}").getBytes(StandardCharsets.UTF_8));
        return "eyJhbGciOiJIUzI1NiJ9." + payload + ".c2ln";
    }

    @Test
    void findTokens_returnsEachTokenOnce_andAtMostTheLimit() {
        assertEquals(List.of(JWT), detector.findTokens(JWT + " " + JWT + " " + JWT));

        StringBuilder text = new StringBuilder();
        for (int i = 0; i < 100; i++) {
            text.append(tokenNumber(i)).append(' ');
        }
        assertEquals(JWTDetector.MAX_TOKENS_PER_TEXT, detector.findTokens(text.toString()).size());
    }

    @Test
    void findTokens_skipsOversizedTokens() {
        String bigPayload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                ("{\"x\":\"" + "A".repeat(20_000) + "\"}").getBytes(StandardCharsets.UTF_8));
        String huge = "eyJhbGciOiJIUzI1NiJ9." + bigPayload + ".c2ln";
        assertTrue(detector.findTokens("token=" + huge).isEmpty());
    }

}
