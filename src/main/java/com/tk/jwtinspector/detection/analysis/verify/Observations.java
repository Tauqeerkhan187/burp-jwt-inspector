package com.tk.jwtinspector.detection.analysis.verify;

import com.tk.jwtinspector.detection.analysis.verify.VerdictClassifier.Observed;
import com.tk.jwtinspector.detection.analysis.verify.VerificationResult.Verdict;

import java.util.function.Supplier;

/**
 * Author: TK
 * Date: 02-01-2027
 * Purpose: The five responses of one check, collected in the order the oracle sends
 * them: real token, broken signature, forged token, then the real token and the
 * broken signature again. ForgeVerifier and the end-to-end test against the demo
 * both collect through here, so the test checks the real order, not a copy of it.
 */
record Observations(Observed baseline, Observed control, Observed forged,
                    Observed baselineAgain, Observed controlAgain) {

    /** Each supplier sends one request and observes the answer. */
    static Observations collect(Supplier<Observed> baseline, Supplier<Observed> control,
                                Supplier<Observed> forged) {
        Observed b = baseline.get();
        Observed c = control.get();
        Observed f = forged.get();
        Observed b2 = baseline.get();
        Observed c2 = control.get();
        return new Observations(b, c, f, b2, c2);
    }

    Verdict verdict() {
        return VerdictClassifier.classify(baseline, baselineAgain, control, controlAgain, forged);
    }
}
