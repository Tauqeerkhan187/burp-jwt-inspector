package com.tk.jwtinspector.detection.analysis.checks;

import com.tk.jwtinspector.detection.analysis.Finding;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;

/**
 * Author: TK
 * Date: 17-12-2026
 * Purpose: Tests for how-the-token-travels findings: cookie flags (HttpOnly,
 * Secure, SameSite) and tokens in URLs, and that the token itself never ends
 * up in a finding's evidence.
 */

class TransportChecksTest {

    private static final String JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ3aWVuZXIifQ.c2ln";

    private static List<String> titles(List<Finding> findings) {
        return findings.stream().map(Finding::title).toList();
    }

    @Test
    void wellConfiguredCookie_hasNoFindings() {
        assertTrue(TransportChecks.forSetCookie(
                "session=" + JWT + "; Path=/; Secure; HttpOnly; SameSite=Lax").isEmpty());
    }

    @Test
    void bareCookie_missesAllThreeFlags() {
        assertEquals(List.of("Token cookie without HttpOnly", "Token cookie without Secure",
                        "Token cookie without SameSite"),
                titles(TransportChecks.forSetCookie("session=" + JWT + "; Path=/")));
    }

    @Test
    void attributes_areCaseInsensitive() {
        assertTrue(TransportChecks.forSetCookie(
                "session=" + JWT + "; httponly; SECURE; samesite=strict").isEmpty());
    }

    @Test
    void sameSiteNone_isReported() {
        assertEquals(List.of("Token cookie with SameSite=None"),
                titles(TransportChecks.forSetCookie("session=" + JWT + "; Secure; HttpOnly; SameSite=None")));
    }

    @Test
    void evidence_neverContainsTheToken() {
        for (Finding f : TransportChecks.forSetCookie("session=" + JWT + "; Path=/")) {
            assertFalse(f.evidence().contains(JWT), f.title());
        }
        assertEquals("Cookie `session` set with no attributes",
                TransportChecks.forSetCookie("session=" + JWT).get(0).evidence());
    }

    @Test
    void tokenInUrl_isReported_withTheTokenMasked() {
        List<Finding> findings = TransportChecks.forUrl("https://example.test/cb?token=" + JWT + "&a=b", JWT);
        assertEquals(List.of("Token sent in the URL"), titles(findings));
        assertEquals("https://example.test/cb?token=<token>&a=b", findings.get(0).evidence());
        assertTrue(TransportChecks.forUrl("https://example.test/", JWT).isEmpty());
    }
}
