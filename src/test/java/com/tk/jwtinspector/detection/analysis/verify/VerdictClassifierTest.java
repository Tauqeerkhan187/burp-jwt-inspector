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

    private static Verdict classify(Observed baseline, Observed baselineAgain,
                                    Observed control, Observed controlAgain, Observed forged) {
        return VerdictClassifier.classify(baseline, baselineAgain, control, controlAgain, forged);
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


    // Content comparison: a logged-in and a logged-out page of the same size.

    private static Observed page(int status, String html) {
        return new Observed(status, 3000, PageWords.of(html));
    }

    private static final String LOGGED_IN =
            "<a href=/>Home</a> <a href=/my-account>My account</a> <a href=/logout>Log out</a>"
            + "<p>Your username is: wiener</p><input name=csrf value=Xb3kVQ2mFfJtH8yq7oP1z9>";
    private static final String LOGGED_OUT =
            "<a href=/>Home</a> <a href=/my-account>My account</a>"
            + "<p>Please log in to see this page</p><input name=csrf value=Qa9TT1mZpL0vR4wE8kD2cY>";

    @Test
    void sameSizeLoggedOutPage_forgedLoggedIn_isAccepted() {
        // By size alone, the broken signature's page looks like the real one: INCONCLUSIVE.
        assertEquals(Verdict.ACCEPTED, classify(page(200, LOGGED_IN), page(200, LOGGED_OUT),
                page(200, LOGGED_IN.replace("Xb3kVQ2mFfJtH8yq7oP1z9", "Zz7Lp0QwErTy5UiOp3AsDf"))));
    }

    @Test
    void sameSizeLoggedOutPage_forgedLoggedOut_isRejected() {
        assertEquals(Verdict.REJECTED, classify(page(200, LOGGED_IN), page(200, LOGGED_OUT), page(200, LOGGED_OUT)));
    }

    @Test
    void forgedSameSizeErrorPage_isNotAccepted() {
        // Same status and size as the real page, but none of what makes it the real page. Its new
        // words could also be another user's page, so it's left to the tester, not guessed.
        assertEquals(Verdict.INCONCLUSIVE, classify(page(200, LOGGED_IN), page(200, LOGGED_OUT),
                page(200, "<p>Invalid token. Something went wrong, please try again</p>")));
    }

    // The lab's home page: logged in and out differ only by the username in the account link.
    private static final String HOME = "<a id=nav href=/>Home</a> <a href=/my-account%s>My account</a><p>Products</p>";

    @Test
    void oneWordDifference_sameUser_isAccepted_wrongKey_isRejected() {
        Observed in = page(200, String.format(HOME, "?id=wiener"));
        Observed out = page(200, String.format(HOME, ""));
        assertEquals(Verdict.ACCEPTED, classify(in, out, page(200, String.format(HOME, "?id=wiener"))));
        assertEquals(Verdict.REJECTED, classify(in, out, page(200, String.format(HOME, ""))));
    }

    @Test
    void otherIdentitysPage_isNotRejected() {
        // Forged sub=administrator: "wiener" is missing, but "administrator" is new.
        Observed in = page(200, String.format(HOME, "?id=wiener"));
        Observed out = page(200, String.format(HOME, ""));
        assertEquals(Verdict.INCONCLUSIVE, classify(in, out, page(200, String.format(HOME, "?id=administrator"))));
    }

    @Test
    void pagesThatSayTheSame_areInconclusive() {
        // A public page: the broken signature gets the same words, so the page doesn't check the token.
        assertEquals(Verdict.INCONCLUSIVE, classify(page(200, LOGGED_IN), page(200, LOGGED_IN), page(200, LOGGED_IN)));
    }

    @Test
    void forgedServerError_isNotJudgedByWords() {
        assertEquals(Verdict.INCONCLUSIVE, classify(page(200, LOGGED_IN), page(200, LOGGED_OUT),
                page(500, "<p>Internal Server Error</p>")));
    }

        // The real and the broken-signature pages each loaded twice: a page whose words change
    // by themselves isn't judged by its words.

    private static final String TIP_PAGE = "<nav>Home Shop</nav><p>Today's tip: %s</p><footer>Contact</footer>";

    @Test
    void publicPageWithRotatingContent_isInconclusive() {
        // Found with the demo's /tips page: a page that ignores the token, with a tip that
        // rotates. 1.4.1 loaded only the real page twice, and tips that those two loads didn't
        // show made the broken signature look logged out: about 1 check in 3 was wrong.
        Observed a = page(200, String.format(TIP_PAGE, "stretch daily"));
        Observed b = page(200, String.format(TIP_PAGE, "drink water"));
        Observed c = page(200, String.format(TIP_PAGE, "sleep well"));
        assertEquals(Verdict.INCONCLUSIVE, classify(a, b, c, c, a)); // 1.4.1: REJECTED
        assertEquals(Verdict.INCONCLUSIVE, classify(a, a, c, b, a)); // 1.4.1: ACCEPTED
        assertEquals(Verdict.INCONCLUSIVE, classify(a, b, b, a, b));
    }

    @Test
    void pageThatChangesByItself_decidedByStatusAndSizeOnly() {
        // "Updated N minutes ago" changes on every load, so the words can't decide.
        String home = "<a href=/my-account%s>My account</a><p>Updated %s ago</p>";
        Observed in = page(200, String.format(home, "?id=wiener", "two minutes"));
        Observed inAgain = page(200, String.format(home, "?id=wiener", "three minutes"));
        Observed out = page(200, String.format(home, "", "four minutes"));
        Observed outAgain = page(200, String.format(home, "", "five minutes"));
        // Logged in and out are the same size here, so nothing can tell them apart ...
        assertEquals(Verdict.INCONCLUSIVE,
                classify(in, inAgain, out, outAgain, page(200, String.format(home, "?id=wiener", "six minutes"))));
        // ... but a refusal still decides.
        assertEquals(Verdict.REJECTED, classify(in, inAgain, out, outAgain, new Observed(302, 0)));
    }

    @Test
    void pageThatChangesByItself_sizesStillDecide() {
        // Words change on every load, but logged in (3,000 bytes) and out (1,200) are far apart.
        Observed in = new Observed(200, 3000, PageWords.of("<p>wiener</p><p>tip one</p>"));
        Observed inAgain = new Observed(200, 3010, PageWords.of("<p>wiener</p><p>tip two</p>"));
        Observed out = new Observed(200, 1200, PageWords.of("<p>guest</p><p>tip three</p>"));
        Observed outAgain = new Observed(200, 1195, PageWords.of("<p>guest</p><p>tip four</p>"));
        assertEquals(Verdict.ACCEPTED, classify(in, inAgain, out, outAgain, new Observed(200, 2990)));
        assertEquals(Verdict.REJECTED, classify(in, inAgain, out, outAgain, new Observed(200, 1205)));
    }

    @Test
    void pageWhoseWordsAndSizeChangeByThemselves_isInconclusive() {
        // A rotating ad that also changes the size: the real page's own two loads differ by
        // 20%, so a broken signature of another size proves nothing.
        Observed in = new Observed(200, 3000, PageWords.of("<p>ad for shoes</p>"));
        Observed inAgain = new Observed(200, 3600, PageWords.of("<p>ad for holidays</p>"));
        Observed out = new Observed(200, 3550, PageWords.of("<p>ad for phones</p>"));
        assertEquals(Verdict.INCONCLUSIVE, classify(in, inAgain, out, out, new Observed(200, 3000)));
    }

    @Test
    void stablePages_wordsStillDecide() {
        // Nothing changes by itself: same result as comparing the three pages once.
        Observed in = page(200, LOGGED_IN);
        Observed out = page(200, LOGGED_OUT);
        assertEquals(Verdict.ACCEPTED, classify(in, in, out, out, page(200, LOGGED_IN)));
        assertEquals(Verdict.REJECTED, classify(in, in, out, out, page(200, LOGGED_OUT)));
    }

    @Test
    void sameTokenGettingTwoDifferentAnswers_isInconclusive() {
        assertEquals(Verdict.INCONCLUSIVE, classify(page(200, LOGGED_IN), page(302, ""),
                page(200, LOGGED_OUT), page(200, LOGGED_OUT), page(200, LOGGED_IN)));
        assertEquals(Verdict.INCONCLUSIVE, classify(page(200, LOGGED_IN), page(200, LOGGED_IN),
                new Observed(302, 0), new Observed(200, 3000), page(200, LOGGED_IN)));
    }
}
