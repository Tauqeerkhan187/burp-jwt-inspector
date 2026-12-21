package com.tk.jwtinspector.detection.analysis.verify;

import com.tk.jwtinspector.detection.analysis.verify.VerdictClassifier.Observed;
import com.tk.jwtinspector.detection.analysis.verify.VerificationResult.Verdict;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 22-11-2026
 * Purpose: Tests for the verification oracle's decision logic. A forged token
 * only counts as ACCEPTED when it behaves like the real token on a page that
 * refuses a broken signature; anything weaker stays INCONCLUSIVE instead of
 * treating any HTTP 200 as success. Includes the three cases from the external
 * security review as regression tests.
 */
class VerdictClassifierTest {

    // A protected page: the real token gets the account page, a broken signature
    // is bounced to login. This is what the PortSwigger labs look like.
    private static final Observed REAL = new Observed(200, 3439);
    private static final Observed BROKEN = new Observed(302, 0);

    private static Verdict classify(Observed baseline, Observed control, Observed forged) {
        return VerdictClassifier.classify(baseline, control, forged);
    }

    @Test
    void forgedLikeReal_onPageThatRefusesBrokenSignature_isAccepted() {
        // The real result from the weak-signing-key lab: byte-identical 200s.
        assertEquals(Verdict.ACCEPTED, classify(REAL, BROKEN, new Observed(200, 3439)));
    }

    @Test
    void smallSizeDifference_isAccepted() {
        // Within 5%: e.g. a CSRF token or timestamp differs between responses.
        assertEquals(Verdict.ACCEPTED, classify(REAL, BROKEN, new Observed(200, 3350)));
    }

    @Test
    void unauthorizedOrForbidden_isRejected() {
        assertEquals(Verdict.REJECTED, classify(REAL, BROKEN, new Observed(401, 50)));
        assertEquals(Verdict.REJECTED, classify(REAL, BROKEN, new Observed(403, 50)));
    }

    @Test
    void forgedBouncedToLogin_isRejected() {
        assertEquals(Verdict.REJECTED, classify(REAL, BROKEN, new Observed(302, 0)));
    }

    @Test
    void forgedLikeBrokenSignature_isRejected() {
        // Some apps answer an invalid token with a logged-out 200 page, not a redirect.
        Observed loggedOut = new Observed(200, 1200);
        assertEquals(Verdict.REJECTED, classify(REAL, loggedOut, new Observed(200, 1210)));
    }

    @Test
    void publicPage_isInconclusive() {
        // Review case 1: every token gets the same public page, so nothing is proven.
        Observed page = new Observed(200, 5000);
        assertEquals(Verdict.INCONCLUSIVE, classify(page, page, page));
    }

    @Test
    void sameLengthDifferentOutcome_isInconclusive() {
        // Review case 2: "allowed" and "blocked" are both 7 bytes. The broken
        // signature looks the same as the real token, so the oracle can't tell.
        Observed sevenBytes = new Observed(200, 7);
        assertEquals(Verdict.INCONCLUSIVE, classify(sevenBytes, sevenBytes, sevenBytes));
    }

    @Test
    void nonPageBaseline_isInconclusive_evenWhenResponsesMatch() {
        // Review case 3: the real token itself gets a 401, so this request proves nothing.
        Observed denied = new Observed(401, 50);
        assertEquals(Verdict.INCONCLUSIVE, classify(denied, denied, denied));
        // Login/logout: everything gets an empty 302.
        Observed redirect = new Observed(302, 0);
        assertEquals(Verdict.INCONCLUSIVE, classify(redirect, redirect, redirect));
    }

    @Test
    void unrelatedResponse_isInconclusive() {
        assertEquals(Verdict.INCONCLUSIVE, classify(REAL, BROKEN, new Observed(500, 120)));
        // A 200 that matches neither the real page nor the refusal.
        assertEquals(Verdict.INCONCLUSIVE, classify(REAL, BROKEN, new Observed(200, 900)));
    }

    @Test
    void similarSize_handlesEmptyBodies() {
        assertTrue(VerdictClassifier.similarSize(0, 0));
        assertFalse(VerdictClassifier.similarSize(0, 100));
    }

        @Test
    void controlServerError_isInconclusive() {
        // ChatGPT review JWT-06: a 503 on the broken-signature request used to count as
        // "the page checks the token", so a forged response matching the real one became ACCEPTED.
        Observed page = new Observed(200, 10);
        assertEquals(Verdict.INCONCLUSIVE, classify(page, new Observed(503, 0), page));
        assertEquals(Verdict.INCONCLUSIVE, classify(page, new Observed(500, 120), page));
        assertEquals(Verdict.INCONCLUSIVE, classify(page, new Observed(429, 40), page));
    }

    @Test
    void controlNotFound_isInconclusive() {
        // A 404 is not a refusal of the token either.
        assertEquals(Verdict.INCONCLUSIVE, classify(REAL, new Observed(404, 50), new Observed(200, 3439)));
    }

    @Test
    void forgedRefused_isStillRejected_whenControlErrored() {
        // A clear refusal of the forged token stands on its own.
        assertEquals(Verdict.REJECTED, classify(REAL, new Observed(503, 0), new Observed(401, 50)));
    }

        @Test
    void forgedGetsInWhereRealTokenIsRefused_isAccepted() {
        // /admin tested with a user's token, forged with sub=administrator.
        Observed denied = new Observed(401, 2600);
        assertEquals(Verdict.ACCEPTED, classify(denied, denied, new Observed(200, 3100)));
        assertEquals(Verdict.ACCEPTED, classify(new Observed(302, 0), new Observed(302, 0), new Observed(200, 3100)));
    }

    @Test
    void realAndForgedBothRefused_isInconclusive() {
        Observed denied = new Observed(401, 2600);
        assertEquals(Verdict.INCONCLUSIVE, classify(denied, denied, new Observed(401, 2600)));
        // A broken signature that gets in proves nothing about the forged one.
        assertEquals(Verdict.INCONCLUSIVE, classify(denied, new Observed(200, 3100), new Observed(200, 3100)));
    }
}
