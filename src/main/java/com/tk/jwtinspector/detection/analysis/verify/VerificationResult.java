package com.tk.jwtinspector.detection.analysis.verify;

/**
 * Author: TK
 * Date: 19-11-2026
 * Purpose: Outcome of replaying a forged token against the server, compared
 * against the real token (baseline) and a broken-signature token (control).
 */

public record VerificationResult(
        Verdict verdict,
        int baselineStatus,
        int controlStatus,
        int forgedStatus,
        int baselineLength,
        int controlLength,
        int forgedLength,
        String detail
) {
    public enum Verdict { ACCEPTED, REJECTED, INCONCLUSIVE, ERROR }

    /** A failed run: no responses to compare. */
    static VerificationResult error(String detail) {
        return new VerificationResult(Verdict.ERROR, -1, -1, -1, -1, -1, -1, detail);
    }

    /** True when the real token got a 2xx, so this request can tell good tokens from bad. */
    public boolean baselineUsable() {
        return baselineStatus >= 200 && baselineStatus < 300;
    }
}
