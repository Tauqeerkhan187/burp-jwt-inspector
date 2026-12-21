package com.tk.jwtinspector.detection;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 21-12-2026
 * Purpose: Tests for the page the user chooses to replay: same-site paths only,
 * nothing that could break the request line, and never state-changing pages.
 */

class ReplayPathTest {

    @Test
    void ordinaryPages_areAllowed() {
        assertNull(ReplayPath.problemWith("/admin"));
        assertNull(ReplayPath.problemWith("/my-account?id=administrator"));
    }

    @Test
    void otherSites_areRefused() {
        assertNotNull(ReplayPath.problemWith("https://evil.test/admin"));
        assertNotNull(ReplayPath.problemWith("//evil.test/admin"));
        assertNotNull(ReplayPath.problemWith("admin"));
        assertNotNull(ReplayPath.problemWith(""));
    }

    @Test
    void requestLineBreakouts_areRefused() {
        assertNotNull(ReplayPath.problemWith("/admin HTTP/1.1\r\nHost: evil.test"));
        assertNotNull(ReplayPath.problemWith("/admin\nX: y"));
        assertNotNull(ReplayPath.problemWith("/my account"));
        assertNotNull(ReplayPath.problemWith("/caf\u00e9"));
    }

    @Test
    void stateChangingPages_areRefused() {
        assertNotNull(ReplayPath.problemWith("/admin/delete?username=carlos"));
        assertNotNull(ReplayPath.problemWith("/LOGOUT"));
    }

    @Test
    void overlongPaths_areRefused() {
        assertNotNull(ReplayPath.problemWith("/" + "a".repeat(ReplayPath.MAX_LENGTH)));
    }
}
