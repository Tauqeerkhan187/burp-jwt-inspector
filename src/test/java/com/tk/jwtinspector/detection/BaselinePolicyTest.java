package com.tk.jwtinspector.detection;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 30-11-2026
 * Purpose: Tests for choosing the request the verification oracle replays:
 * only a GET that returned a 2xx page or API response counts, so redirects,
 * static files and state-changing requests are never used as the baseline.
 */

class BaselinePolicyTest {

    @Test
    void getReturningHtmlOrJson_isGoodBaseline() {
        assertTrue(BaselinePolicy.isGoodBaseline("GET", 200, "text/html; charset=utf-8"));
        assertTrue(BaselinePolicy.isGoodBaseline("GET", 200, "application/json"));
        assertTrue(BaselinePolicy.isGoodBaseline("GET", 200, "application/problem+json"));
        assertTrue(BaselinePolicy.isGoodBaseline("get", 200, "TEXT/HTML"));

    }

    @Test
    void redirectOrError_isNotBaseline() {
        // e.g. GET /logout -> 302, the trap from the sig2n lab
        assertFalse(BaselinePolicy.isGoodBaseline("GET", 302, "text/html"));
        assertFalse(BaselinePolicy.isGoodBaseline("GET", 401, "application/json"));

    }

    @Test
    void staticFiles_areNotBaseline() {
        //They load with any token, so every forgery would look ACCEPTED.
        assertFalse(BaselinePolicy.isGoodBaseline("GET", 200, "text/css"));
        assertFalse(BaselinePolicy.isGoodBaseline("GET", 200, "application/javascript"));
        assertFalse(BaselinePolicy.isGoodBaseline("GET", 200, "image/svg+xml"));
        assertFalse(BaselinePolicy.isGoodBaseline("GET", 200, null));

    }

    @Test
    void stateChangingRequests_areNotBaseline() {
        // Never auto-replay something that changes state.
        assertFalse(BaselinePolicy.isGoodBaseline("POST", 200, "text/html"));
    
    }
}
