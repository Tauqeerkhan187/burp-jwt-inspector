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

        @Test
    void stateChangingPaths_areNeverReplayed() {
        // Security reviews (TK-03 / JWT-04): some apps change state with plain GETs.
        for (String path : new String[]{"/logout", "/admin/delete?username=carlos",
                "/account/reset-password", "/api/v1/sessions/revoke", "/newsletter/unsubscribe?id=1",
                "/my-account/change-email?action=CONFIRM", "/user/deactivate", "/Sign-Out"}) {
            assertFalse(BaselinePolicy.isSafeToReplay(path), path);
        }
    }

    @Test
    void ordinaryPages_canBeReplayed() {
        for (String path : new String[]{"/my-account?id=wiener", "/", "/api/v1/profile", "/admin"}) {
            assertTrue(BaselinePolicy.isSafeToReplay(path), path);
        }
    }

    @Test
    void encodedStateChangingPaths_areNeverReplayed() {
        // Found in the v1.4.0 review: servers decode %64 to d, so this still deletes carlos.
        for (String path : new String[]{"/admin/%64elete?username=carlos", "/%6Cogout",
                "/account/de%6Cete", "/admin/%2564elete?username=carlos"}) {
            assertFalse(BaselinePolicy.isSafeToReplay(path), path);
        }
    }

    @Test
    void ordinaryEncodedPages_canStillBeReplayed() {
        assertTrue(BaselinePolicy.isSafeToReplay("/search?q=caf%C3%A9&page=2"));
        assertTrue(BaselinePolicy.isSafeToReplay("/files/100%"));
    }
}
