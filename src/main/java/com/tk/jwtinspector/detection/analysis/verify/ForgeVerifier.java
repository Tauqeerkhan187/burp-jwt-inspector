package com.tk.jwtinspector.detection.analysis.verify;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.tk.jwtinspector.detection.analysis.verify.VerdictClassifier.Observed;

import java.util.Comparator;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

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
        return new Observed(response.statusCode(), response.body().length(),
                PageWords.of(response.body().getBytes()));
    }

    private static String describe(Verdict v, String target, Observed b, Observed c, Observed f) {
        String nums = String.format(Locale.ROOT,
                "%s: real token HTTP %d (%d bytes), broken signature HTTP %d (%d bytes), forged HTTP %d (%d bytes)",
                target, b.status(), b.length(), c.status(), c.length(), f.status(), f.length());

        return switch (v) {
            case ACCEPTED -> acceptedReason(b) + contentNote(b, c, f) + "\n" + nums;
            case REJECTED -> "Server refused the forged token." + contentNote(b, c, f) + "\n" + nums;
            case INCONCLUSIVE -> inconclusiveReason(b, c, f) + ".\n" + nums;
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

    private static String inconclusiveReason(Observed baseline, Observed control, Observed forged) {
        if (!VerdictClassifier.isSuccess(baseline.status())) {
            return "The real token doesn't get a normal page here, and the forged token didn't get in "
                    + "either, so this page can't tell good tokens from bad. Change the page to replay: one "
                    + "the real token can open, or one only the forged identity should open (e.g. /admin)";
        }
        if (!VerdictClassifier.controlWasRefused(baseline, control)) {
            if (VerdictClassifier.isSuccess(control.status())) {
                return "A broken signature gets the same page as the real token, so this page doesn't "
                        + "check the token. Change the page to replay to one that needs login, then retry";
            }
            return "The broken-signature request got HTTP " + control.status()
                    + ", an error rather than a refusal, so this check proves nothing. Retry in a moment";
        }
        if (VerdictClassifier.canCompareWords(baseline, control, forged)) {
            Set<String> newWords = VerdictClassifier.onlyIn(forged, control);
            newWords.removeAll(baseline.words());
            String extra = newWords.isEmpty() ? "" : ", but also words neither other page has (e.g. "
                    + examples(newWords) + "): maybe a logged-in page for another identity, maybe an error page";
            return "The forged page has only " + markerCount(baseline, control, forged) + extra
                    + ". Compare the responses in Repeater";
        }

        return "Couldn't decide automatically, compare the responses manually";
    }

    /** For verdicts decided by content, which words decided. Empty when sizes decided. */
    
    private static String contentNote(Observed b, Observed c, Observed f) {
        if (!VerdictClassifier.canCompareWords(b, c, f)) {
            return "";
        }
        return "\nBy content: the forged page has " + markerCount(b, c, f) + ".";
    }

    /**
     * How many of the words only the real token's page has are on the forged page, with the
     * longest of them as examples: "username" or "wiener" says more than "is".
     */
    
    private static String markerCount(Observed b, Observed c, Observed f) {
        Set<String> markers = VerdictClassifier.onlyIn(b, c);
        long found = markers.stream().filter(f.words()::contains).count();
        return String.format(Locale.ROOT,
                "%d of the %d words only the real token's page has (e.g. %s)", found, markers.size(), examples(markers));
    }

    /** The three longest words, as examples. */
    
    private static String examples(Set<String> words) {
        return words.stream()
                .sorted(Comparator.comparingInt(String::length).reversed().thenComparing(Comparator.naturalOrder()))
                .limit(3)
                .collect(Collectors.joining(", "));
    }
}
