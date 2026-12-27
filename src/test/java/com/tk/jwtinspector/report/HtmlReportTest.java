package com.tk.jwtinspector.report;

import com.tk.jwtinspector.detection.analysis.Finding;
import com.tk.jwtinspector.detection.analysis.Severity;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 17-12-2026
 * Purpose: Tests for the HTML report: hostile token values are escaped, scripts
 * are blocked by the CSP, tokens and secrets are hidden unless asked for, and
 * only tokens with findings are included.
 */

class HtmlReportTest {

    private static final Instant NOW = Instant.parse("2026-12-17T12:00:00Z");
    private static final Finding MEDIUM = new Finding(Severity.MEDIUM, "HMAC algorithm in use (HS256)", "d", "r", "HS256");

    private static String b64(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static String jwt(String header, String claims) {
        return b64(header) + "." + b64(claims) + ".c2lnbmF0dXJlc2lnbmF0dXJl";
    }

    private static final String TOKEN = jwt("{\"alg\":\"HS256\"}", "{\"sub\":\"wiener\"}");

    private static ReportEntry entry(String token, String url, List<Finding> findings, String secret) {
        return new ReportEntry(token, "GET", url, "Request header: Cookie", findings, secret);
    }

    @Test
    void hostileValues_areEscaped() {
        String evil = "<script>alert(1)</script>";
        String token = jwt("{\"alg\":\"HS256\",\"kid\":\"" + evil + "\"}", "{\"sub\":\"<img src=x onerror=alert(1)>\"}");
        Finding finding = new Finding(Severity.HIGH, "kid " + evil, evil, evil, evil);
        String html = HtmlReport.build(List.of(entry(token, "https://x.test/?q=" + evil, List.of(finding), evil)), true, NOW);

        assertFalse(html.contains("<script"), "no script tag may reach the page");
        assertFalse(html.contains("<img"), "no img tag may reach the page");
        assertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    @Test
    void csp_blocksScripts() {
        String html = HtmlReport.build(List.of(entry(TOKEN, "https://x.test/", List.of(MEDIUM), null)), false, NOW);
        assertTrue(html.contains("Content-Security-Policy\" content=\"default-src 'none';"));
        assertFalse(html.contains("script-src"));
    }

    @Test
    void masked_byDefault() {
        String url = "https://x.test/cb?token=" + TOKEN;
        String html = HtmlReport.build(List.of(entry(TOKEN, url, List.of(MEDIUM), "secret1")), false, NOW);

        assertFalse(html.contains(TOKEN), "full token must not appear");
        assertFalse(html.contains("secret1"), "cracked secret must not appear");
        assertTrue(html.contains("cracked (7 characters, hidden)"));
        assertTrue(html.contains("https://x.test/cb?token=\u2026"));
        assertTrue(html.contains("{&quot;sub&quot;:&quot;wiener&quot;}"), "claims are still shown decoded");
    }

    @Test
    void includeSecrets_showsTokenAndSecret_withWarning() {
        String html = HtmlReport.build(List.of(entry(TOKEN, "https://x.test/", List.of(MEDIUM), "secret1")), true, NOW);
        assertTrue(html.contains(TOKEN));
        assertTrue(html.contains("secret1"));
        assertTrue(html.contains("class=\"warning\""));
    }

    @Test
    void onlyTokensWithFindings_mostSevereHostFirst() {
        String other = jwt("{\"alg\":\"RS256\"}", "{\"sub\":\"carlos\"}");
        Finding critical = new Finding(Severity.CRITICAL, "alg none accepted", "d", "r", "none");
        String html = HtmlReport.build(List.of(
                entry(TOKEN, "https://low.test/", List.of(MEDIUM), null),
                entry(other, "https://clean.test/", List.of(), null),
                entry(other, "https://crit.test/", List.of(critical), null)), false, NOW);

        assertFalse(html.contains("clean.test"));
        assertTrue(html.indexOf("crit.test") < html.indexOf("low.test"));
        assertTrue(html.contains("2 tokens with findings"));
    }

    @Test
    void emptyReport_saysSo() {
        String html = HtmlReport.build(List.of(), false, NOW);
        assertTrue(html.contains("No tokens with findings."));
        assertTrue(html.contains("Generated 2026-12-17 12:00:00 UTC"));
    }

    @Test
    void masked_hidesQueryValues_keepsNames() {
        // Found in the v1.4.0 review: query strings carry other credentials too.
        String url = "https://api.example.test/orders?api_key=sk_live_51HxQz8Kq2&session=9f8e7d6c5b4a#top";
        Finding inUrl = new Finding(Severity.MEDIUM, "Token sent in the URL", "d", "r", url);
        String html = HtmlReport.build(List.of(entry(TOKEN, url, List.of(inUrl), null)), false, NOW);

        assertFalse(html.contains("sk_live_51HxQz8Kq2"), "API key must not appear");
        assertFalse(html.contains("9f8e7d6c5b4a"), "session ID must not appear");
        assertTrue(html.contains("/orders?api_key=\u2026&amp;session=\u2026"));
        assertTrue(HtmlReport.build(List.of(entry(TOKEN, url, List.of(inUrl), null)), true, NOW)
                .contains("sk_live_51HxQz8Kq2"), "full reports keep the query");
    }

    @Test
    void directionAndControlCharacters_areShownNotApplied() {
        assertEquals("admin[U+202E]txt.exe", HtmlReport.escape("admin\u202Etxt.exe"));
        assertEquals("a[U+0000]b[U+2066]c", HtmlReport.escape("a\u0000b\u2066c"));
        assertEquals("line\nnext\ttab", HtmlReport.escape("line\nnext\ttab"));
    }
}
