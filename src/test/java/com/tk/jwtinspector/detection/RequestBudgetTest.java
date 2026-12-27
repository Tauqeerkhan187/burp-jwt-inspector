package com.tk.jwtinspector.detection;

import org.junit.jupiter.api.Test;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 26-12-2026
 * Purpose: Tests for the per-host request budget: it stops at the limit, takes all
 * or nothing, keeps hosts apart, holds under concurrent use, and resets.
 */

class RequestBudgetTest {

    @Test
    void stopsAtTheLimit_allOrNothing() {
        RequestBudget budget = new RequestBudget(10);
        assertTrue(budget.tryTake("lab.test", 3));
        assertTrue(budget.tryTake("lab.test", 6));
        assertFalse(budget.tryTake("lab.test", 3), "only 1 left, so 3 don't fit");
        assertEquals(1, budget.remaining("lab.test"), "a refused take takes nothing");
        assertTrue(budget.tryTake("lab.test", 1));
        assertEquals(0, budget.remaining("lab.test"));
    }

    @Test
    void hostsHaveSeparateBudgets_caseInsensitive() {
        RequestBudget budget = new RequestBudget(3);
        assertTrue(budget.tryTake("Lab.Test", 3));
        assertFalse(budget.tryTake("lab.test", 1));
        assertTrue(budget.tryTake("other.test", 3));
    }

    @Test
    void trailingDot_isTheSameHost() {
        RequestBudget budget = new RequestBudget(3);
        assertTrue(budget.tryTake("lab.test.", 3));
        assertFalse(budget.tryTake("lab.test", 1));
    }

    @Test
    void confirmations_areRememberedPerHost() {
        RequestBudget budget = new RequestBudget();
        assertFalse(budget.isConfirmed("lab.test"));
        budget.confirm("lab.test");
        assertTrue(budget.isConfirmed("LAB.test"));
        assertFalse(budget.isConfirmed("other.test"));
    }

    @Test
    void reset_forgetsCountsAndConfirmations() {
        RequestBudget budget = new RequestBudget(3);
        budget.tryTake("lab.test", 3);
        budget.confirm("lab.test");
        budget.reset();
        assertEquals(3, budget.remaining("lab.test"));
        assertFalse(budget.isConfirmed("lab.test"));
    }

    @Test
    void neverOverspends_underConcurrentUse() throws InterruptedException {
        RequestBudget budget = new RequestBudget(60);
        AtomicInteger granted = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        for (int i = 0; i < 100; i++) {
            pool.submit(() -> {
                if (budget.tryTake("lab.test", 3)) {
                    granted.incrementAndGet();
                }
            });
        }
        pool.shutdown();
        assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS));
        assertEquals(20, granted.get(), "60 / 3 = 20 checks, no more");
        assertEquals(0, budget.remaining("lab.test"));
    }
}
