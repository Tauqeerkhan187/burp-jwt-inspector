package com.tk.jwtinspector.detection.analysis.verify;

import com.tk.jwtinspector.detection.analysis.verify.VerificationResult.Verdict;

/**
 * Author: TK
 * Date: 22-11-2026
 * Purpose: Pure decision logic for the verification oracle. Compares three
 * responses to the same request: the real token (baseline), the real token with
 * a broken signature (control) and the forged token. A forgery only counts as
 * ACCEPTED when the page provably checks the token: the broken signature must
 * be refused (auth error, redirect or a different page), not just answered with an error
 * Has no Burp/Montoya dependency, so it can be unit-tested directly.
 */

final class VerdictClassifier {

    // Bodies whose sizes differ by less than this fraction count as "about the same".
    static final double LENGTH_TOLERANCE = 0.05;

    /** The parts of a response the oracle compares. */
    record Observed(int status, int length) { }

    private VerdictClassifier() { }

    static Verdict classify(Observed baseline, Observed control, Observed forged) {
        
        // 1. The real token must get a normal page here, or this request can't tell anything.
        //    One exception: a page the real token is refused (e.g. /admin as an ordinary user)
        //    that the forged token opens, while the broken signature is refused too. Then the
        //    server accepted the forged token and the identity in it.

        if (!isSuccess(baseline.status())) {
            return gotInWhereRealTokenCant(baseline, control, forged) ? Verdict.ACCEPTED : Verdict.INCONCLUSIVE;
        }
        
        // 2. Clear refusals of the forged token: auth error or bounced to login.
        
        if (isRefusal(forged.status())) return Verdict.REJECTED;

        // 3. The broken signature must be refused, or this page proves nothing. If it got the 
        //    same page as the real token, the page doesn't check the token; if it got an error
        //    (500, 503, 429, 404), the server failed rather than refused.

        if (!controlWasRefused(baseline, control)) return Verdict.INCONCLUSIVE;

        // 4. Forged behaves like the real token, and unlike the broken one.
        
        if (looksAlike(baseline, forged)) return Verdict.ACCEPTED;

        // 5. Forged behaves like the broken one.
        
        if (looksAlike(control, forged)) return Verdict.REJECTED;

        return Verdict.INCONCLUSIVE;
    }

    /**
     * True if the broken-signature request was turned away: an auth error, a redirect
     * (e.g. to login), or a different 2xx page (e.g. a logged-out version of the page).
     */

    static boolean controlWasRefused(Observed baseline, Observed control) {
        if(isRefusal(control.status())) return true;
        return isSuccess(control.status()) && !looksAlike(baseline, control);
    }

    /** The real token and the broken signature are refused here, but the forged token gets in */
    static boolean gotInWhereRealTokenCant(Observed baseline, Observed control, Observed forged) {
        return isRefusal(baseline.status()) && isRefusal(control.status()) && isSuccess(forged.status());

    }


    static boolean isSuccess(int status) {
        return status >= 200 && status < 300;
    }

    static boolean looksAlike(Observed a, Observed b) {
        return a.status() == b.status() && similarSize(a.length(), b.length());
    }

    static boolean similarSize(int a, int b) {
        int max = Math.max(a, b);
        return max == 0 || Math.abs(a - b) <= max * LENGTH_TOLERANCE;
    }

    private static boolean isRefusal(int status) {
        return status == 401 || status == 403 || (status >= 300 && status < 400);
    }
}
