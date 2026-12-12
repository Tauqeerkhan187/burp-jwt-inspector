package com.tk.jwtinspector.detection;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 12-12-2026
 * Purpose: Tests for which bodies the passive scanner reads (security review
 * TK-02 / JWT-02): text up to the size limit is scanned; binary types, empty
 * bodies and oversized bodies are skipped.
 */
class ScanLimitsTest {

    @Test
    void textBodies_areScanned() {
        assertTrue(ScanLimits.shouldScanBody("application/json", 500));
        assertTrue(ScanLimits.shouldScanBody("text/html; charset=utf-8", 500));
        assertTrue(ScanLimits.shouldScanBody(null, 500));   // unknown type: still scanned
    }

    @Test
    void binaryBodies_areSkipped() {
        for (String type : new String[]{"image/png", "application/octet-stream", "font/woff2",
                "application/zip", "application/gzip", "application/pdf", "video/mp4"}) {
            assertFalse(ScanLimits.shouldScanBody(type, 500), type);
        }
    }

    @Test
    void emptyAndOversizedBodies_areSkipped() {
        assertFalse(ScanLimits.shouldScanBody("application/json", 0));
        assertTrue(ScanLimits.shouldScanBody("application/json", ScanLimits.MAX_BODY_BYTES));
        assertFalse(ScanLimits.shouldScanBody("application/json", ScanLimits.MAX_BODY_BYTES + 1));
    }
}
