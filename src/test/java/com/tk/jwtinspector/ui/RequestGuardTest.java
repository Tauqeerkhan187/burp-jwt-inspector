package com.tk.jwtinspector.ui;

import com.tk.jwtinspector.detection.RequestBudget;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 26-12-2026
 * Purpose: Tests for the decision in front of every request the extension sends:
 * ask the first time, send once agreed, refuse when the budget has no room.
 */

class RequestGuardTest {

    @Test
    void firstTime_asks_thenSendsOnceAgreed() {
        RequestBudget budget = new RequestBudget();
        assertEquals(RequestGuard.Decision.ASK, RequestGuard.decide(budget, "lab.test", 3));
        budget.confirm("lab.test");
        assertEquals(RequestGuard.Decision.SEND, RequestGuard.decide(budget, "lab.test", 3));
    }

    @Test
    void noRoomLeft_isRefused_evenWhenAgreed() {
        RequestBudget budget = new RequestBudget();
        budget.confirm("lab.test");
        assertTrue(budget.tryTake("lab.test", RequestBudget.DEFAULT_LIMIT - 2));
        assertEquals(RequestGuard.Decision.OVER_BUDGET, RequestGuard.decide(budget, "lab.test", 3));
        assertEquals(RequestGuard.Decision.SEND, RequestGuard.decide(budget, "lab.test", 2));
    }

    @Test
    void plural_readsWell() {
        assertEquals("1 request", RequestGuard.plural(1));
        assertEquals("3 requests", RequestGuard.plural(3));
    }
}
