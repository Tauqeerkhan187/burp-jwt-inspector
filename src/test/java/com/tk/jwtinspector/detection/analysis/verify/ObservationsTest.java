package com.tk.jwtinspector.detection.analysis.verify;

import com.tk.jwtinspector.detection.analysis.verify.VerdictClassifier.Observed;
import com.tk.jwtinspector.detection.analysis.verify.VerificationResult.Verdict;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 02-01-2027
 * Purpose: The oracle sends its five requests in a fixed order, and the second
 * loads really are second loads of the same requests.
 */
class ObservationsTest {

    @Test
    void collect_sendsInTheOraclesOrder() {
        List<String> sent = new ArrayList<>();
        Observations o = Observations.collect(answer(sent, "real", 200, 3000),
                answer(sent, "broken", 302, 0), answer(sent, "forged", 200, 3000));

        assertEquals(List.of("real", "broken", "forged", "real", "broken"), sent);
        assertEquals(200, o.baselineAgain().status());
        assertEquals(302, o.controlAgain().status());
        assertEquals(Verdict.ACCEPTED, o.verdict());
    }

    private static Supplier<Observed> answer(List<String> sent, String name, int status, int length) {
        return () -> {
            sent.add(name);
            return new Observed(status, length);
        };
    }
}
