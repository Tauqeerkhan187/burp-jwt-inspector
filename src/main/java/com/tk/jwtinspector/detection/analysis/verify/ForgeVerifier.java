package com.tk.jwtinspector.detection.analysis.verify;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.tk.jwtinspector.detection.analysis.verify.VerdictClassifier.Observed;

import java.util.Locale;

import static com.tk.jwtinspector.detection.analysis.verify.VerificationResult.Verdict;

/**
 * Author: TK
 * Date: 19-11-2026
 * Purpose: Differential oracle for forged tokens. Sends the same request three
 * times: with the real token (baseline), with the real token's signature broken
 * (negative control) and with the forged token. Classifies the forged token as
 * accepted only if it behaves like the real token on a page that refuses the
 * broken one, instead of assuming HTTP 200 means success.
 *
 * Blocking network calls: callers must run verify() off the Swing EDT.
 */

public class ForgeVerifier {

    private final MontoyaApi api;

    public ForgeVerifier(MontoyaApi api) {
        this.api = api;
    }

    public VerificationResult verify(HttpRequest baselineRequest, HttpRequest controlRequest,
                                     HttpRequest forgedRequest) {
        try {
            String target = baselineRequest.method() + " " + baselineRequest.url();
            HttpResponse baseline = send(baselineRequest);
            HttpResponse control = send(controlRequest);
            HttpResponse forged = send(forgedRequest);

            if (baseline == null || control == null || forged == null) {
                return VerificationResult.error("No response received for one of the requests.");
            }

            Observed b = observe(baseline);
            Observed c = observe(control);
            Observed f = observe(forged);
            Verdict verdict = VerdictClassifier.classify(b, c, f);

            return new VerificationResult(verdict,
                    b.status(), c.status(), f.status(),
                    b.length(), c.length(), f.length(),
                    describe(verdict, target, b, c, f));
        } catch (Exception e) {
            return VerificationResult.error("Request failed: " + e.getMessage());
        }
    }

    private HttpResponse send(HttpRequest request) {
        return api.http().sendRequest(request).response();
    }

    private static Observed observe(HttpResponse response) {
        return new Observed(response.statusCode(), response.body().length());
    }

    private static String describe(Verdict v, String target, Observed b, Observed c, Observed f) {
        String nums = String.format(Locale.ROOT,
                "%s: real token HTTP %d (%d bytes), broken signature HTTP %d (%d bytes), forged HTTP %d (%d bytes)",
                target, b.status(), b.length(), c.status(), c.length(), f.status(), f.length());

        return switch (v) {
            case ACCEPTED -> acceptedReason(b) + "\n" + nums;
            case REJECTED -> "Server refused the forged token.\n" + nums;
            case INCONCLUSIVE -> inconclusiveReason(b, c) + ".\n" + nums;
            case ERROR -> nums;
        };
    }

    private static String acceptedReason(Observed baseline) {
        if (VerdictClassifier.isSuccess(baseline.status())) {
            return "Server treated the forged token like the real one and refused a broken signature.";
        }
        return "The forged token opened a page the real token is refused, and a broken signature was "
                + "refused too: the server accepted the forged token and the identity in it.";

    }
    
    private static String inconclusiveReason(Observed baseline, Observed control) {
        if (!VerdictClassifier.isSuccess(baseline.status())) {
            return "The real token doesn't get a normal page here, and the forged token didn't get in "
                    + "either, so this page can't tell good tokens from bad. Change the page to replay: one "
                    + "the real token can open, or one only the forged identity should open (e.g. /admin)";

        }
        
        if (VerdictClassifier.looksAlike(baseline, control)) {
            return "A broken signature gets the same response as the real token, so this page doesn't "
                    + "check the token. Change the page to replay to one that needs login, then retry";
        }

        if (VerdictClassifier.controlWasRefused(baseline, control)) {
            return "The broken-signature request got HTTP " + control.status()
                    + ", an error rather than a refusal, so this check proves nothing. Retry in a moment";
        }

        return "Couldn't decide automatically, compare the responses manually";
    }

}
