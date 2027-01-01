package com.tk.jwtinspector.detection.analysis.verify;

import com.tk.jwtinspector.detection.analysis.verify.VerificationResult.Verdict;
import java.util.HashSet;
import java.util.Set;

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

    // Content comparison, used when the broken signature gets a normal (2xx) page:
    // the words only the real token's page has ("markers": the username, "log out")
    // say what being logged in looks like here.
    
    static final double LENGTH_TOLERANCE = 0.05; // Bodies whose sizes differ by less than this fraction count as "about the same".
    static final int MIN_DIFFERENT_WORDS = 1;   // e.g. only the username in a "My account" link
    static final double LIKE_REAL = 0.7;        // forged page has at least this share of the markers
    static final double LIKE_BROKEN = 0.3;      // ... or at most this share


    /** The parts of a response the oracle compares. words is null when the body's
     * words aren't known; then only the status and size are compared.
     */
    record Observed(int status, int length, Set<String> words) { 
        Observed (int status, int length) {
            this(status, length, null);
        }
    }

    private VerdictClassifier() { }

    /**
     * As classify(baseline, control, forged), with the real token's page and the broken
     * signature's page each loaded twice. A page that answers the same token with two
     * different statuses (200, then 302) can't be used. A page whose words change by
     * themselves (a rotating tip or ad, "3 minutes ago") can't be judged by its words: two
     * loads never show everything that rotates, and a word only one load had passes for
     * "logged in" or "logged out". Then only status and size decide, and only if the size
     * holds still too.
     */
    static Verdict classify(Observed baseline, Observed baselineAgain,
                            Observed control, Observed controlAgain, Observed forged) {
        if (baselineAgain.status() != baseline.status() || controlAgain.status() != control.status()) {
            return Verdict.INCONCLUSIVE;
        }
        if (!changesByItself(baseline, baselineAgain) && !changesByItself(control, controlAgain)) {
            return classify(baseline, control, forged);
        }
        if (!similarSize(baseline.length(), baselineAgain.length())
                || !similarSize(control.length(), controlAgain.length())) {
            return Verdict.INCONCLUSIVE;
        }
        return classify(withoutWords(baseline), withoutWords(control), withoutWords(forged));
    }

    /** Words on one of the two loads of the same page but not the other. */
    static Set<String> noise(Observed load, Observed loadAgain) {
        if (load.words() == null || loadAgain.words() == null) {
            return Set.of();
        }
        Set<String> noise = onlyIn(load, loadAgain);
        noise.addAll(onlyIn(loadAgain, load));
        return noise;
    }

    /** True if two loads of the same page have different words. */
    static boolean changesByItself(Observed load, Observed loadAgain) {
        return !noise(load, loadAgain).isEmpty();
    }

    /** The same response with its words forgotten, so only status and size are compared. */
    static Observed withoutWords(Observed page) {
        return new Observed(page.status(), page.length());
    }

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

        // 4. With a logged-out page to compare against, the words decide: the forged page
        //    must show what only the real token's page shows, and little of what only the
        //    broken one's shows.
        
        if (canCompareWords(baseline, control, forged)) {
            double realShare = share(onlyIn(baseline, control), forged);
            double brokenShare = share(onlyIn(control, baseline), forged);
            if (forged.status() == baseline.status() && realShare >= LIKE_REAL && brokenShare <= LIKE_BROKEN) {
                return Verdict.ACCEPTED;
            }
            
            // Rejected only if the forged page is the logged-out one: it lacks what the real page
            // shows AND has nothing the logged-out page lacks. A page with new words (e.g.
            // "administrator" in place of "wiener") may be a logged-in page for another identity.

            if (realShare <= LIKE_BROKEN && onlyIn(forged, control).isEmpty()) return Verdict.REJECTED;
            return Verdict.INCONCLUSIVE;
        }

        // 5. Otherwise status and size: forged behaves like the real token, and unlike the broken one.
        
        if (looksAlike(baseline, forged)) return Verdict.ACCEPTED;

        // 6. Forged behaves like the broken one.
        
        if (looksAlike(control, forged)) return Verdict.REJECTED;

        return Verdict.INCONCLUSIVE;
    }

    /**
     * All three pages have known words, and the broken signature and the forged token both
     * got a normal page. A forged token that causes a server error isn't compared by words:
     * an error isn't a refusal (and after a kid injection, it may be the finding).
     */

    static boolean canCompareWords(Observed baseline, Observed control, Observed forged) {
        return baseline.words() != null && control.words() != null && forged.words() != null
                && isSuccess(control.status()) && isSuccess(forged.status());
    }

    /** Words on page a that page b doesn't have. */
    static Set<String> onlyIn(Observed a, Observed b) {
        Set<String> only = new HashSet<>(a.words());
        only.removeAll(b.words());
        return only;
    }

    /** Share of these words that the page has; 0 when there are none to look for. */
    static double share(Set<String> words, Observed page) {
        if (words.isEmpty()) {
            return 0;
        }
        int found = 0;
        for (String w : words) {
            if (page.words().contains(w)) {
                found++;
            }
        }
        return (double) found / words.size();
    }

    /**
     * True if the broken-signature request was turned away: an auth error, a redirect
     * (e.g. to login), or a different 2xx page (e.g. a logged-out version of the page).
     */

    static boolean controlWasRefused(Observed baseline, Observed control) {
        if(isRefusal(control.status())) return true;
        if (!isSuccess(control.status())) return false;
        if (baseline.words() != null && control.words() != null) {
            // Same-size pages can still say different things (logged in vs. logged out).
            return onlyIn(baseline, control).size() + onlyIn(control, baseline).size() >= MIN_DIFFERENT_WORDS;
        }
        return !looksAlike(baseline, control);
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
