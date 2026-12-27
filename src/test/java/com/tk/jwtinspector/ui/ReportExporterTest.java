package com.tk.jwtinspector.ui;

import com.tk.jwtinspector.detection.DetectedToken;
import com.tk.jwtinspector.detection.TokenStore;
import com.tk.jwtinspector.detection.analysis.Finding;
import com.tk.jwtinspector.detection.analysis.Severity;
import com.tk.jwtinspector.report.ReportEntry;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 19-12-2026
 * Purpose: Tests for the export's non-Swing parts: entries carry each token's
 * findings and secret, source labels read well, and file names end in .html.
 */

class ReportExporterTest {

    private static DetectedToken token(String raw, DetectedToken.TokenSource source, String detail) {
        return new DetectedToken(raw, source, detail, "GET", "https://example.test/", Instant.now(), null);
    }

    @Test
    void entries_carryFindingsAndSecret() {
        TokenStore store = new TokenStore();
        store.add(token("tok", DetectedToken.TokenSource.REQUEST_HEADER, "Cookie"));
        List<Finding> findings = List.of(new Finding(Severity.MEDIUM, "t", "d", "r", "e"));
        store.addFindings("tok", findings);
        store.recordCrackedSecret("tok", "secret1");

        ReportEntry entry = ReportExporter.entriesFrom(store).get(0);
        assertEquals("tok", entry.rawToken());
        assertEquals(findings, entry.findings());
        assertEquals("secret1", entry.crackedSecret());
        assertEquals("Request header: Cookie", entry.source());
    }

    @Test
    void sourceLabel_dropsTheBodyDetail() {
        assertEquals("Response body",
                ReportExporter.sourceLabel(token("t", DetectedToken.TokenSource.RESPONSE_BODY, "Body")));
        assertEquals("Request parameter: URL",
                ReportExporter.sourceLabel(token("t", DetectedToken.TokenSource.REQUEST_PARAM, "URL")));
    }

    @Test
    void fileNames_endInHtml() {
        assertEquals("jwt-inspector-report-2026-12-19-1905.html",
                ReportExporter.defaultFileName(LocalDateTime.of(2026, 12, 19, 19, 5)));
        assertEquals("report.html", ReportExporter.withHtmlExtension(new File("report")).getName());
        assertEquals("Report.HTML", ReportExporter.withHtmlExtension(new File("Report.HTML")).getName());
    }

    @Test
    void report_isWrittenForTheOwnerOnly_andReplacedWhole() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("report-test");
        java.nio.file.Path target = dir.resolve("report.html");
        java.nio.file.Files.writeString(target, "old");

        ReportExporter.writeReport(target, "<html>new</html>");

        assertEquals("<html>new</html>", java.nio.file.Files.readString(target));
        if (java.nio.file.Files.getFileStore(dir).supportsFileAttributeView(
                java.nio.file.attribute.PosixFileAttributeView.class)) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(
                    java.nio.file.Files.getPosixFilePermissions(target)));
        }
        try (var left = java.nio.file.Files.list(dir)) {
            assertEquals(1L, left.count(), "no temporary file is left behind");
        }
    }
}
