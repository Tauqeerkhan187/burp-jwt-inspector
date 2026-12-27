package com.tk.jwtinspector.report;

import com.tk.jwtinspector.detection.analysis.Finding;
import com.tk.jwtinspector.detection.analysis.Severity;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Author: TK
 * Date: 17-12-2026
 * Purpose: Builds a self-contained HTML report of the tokens that have findings,
 * grouped by host, most severe first.
 *
 * Everything in a token is attacker-controlled (claims, kid, the URL it came
 * from), so every such value goes through escape() before it reaches the page.
 * As a second layer, the page's Content-Security-Policy allows no scripts at
 * all: a value that slipped past escaping still can't run code.
 *
 * By default tokens are shortened and cracked secrets are not shown, because
 * the report may be handed to someone else. includeSecrets puts both in full.
 */

public final class HtmlReport {

    private static final String CSP = 
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";


    private static final DateTimeFormatter STAMP =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);

    private HtmlReport() {  }

    
    public static String build(List<ReportEntry> entries, boolean includeSecrets, Instant generatedAt) {
        List<ReportEntry> withFindings = new ArrayList<>();
        for (ReportEntry entry : entries) {
            if (!entry.findings().isEmpty()) {
                withFindings.add(entry);
            }
        }
        withFindings.sort(Comparator.comparing(HtmlReport::highestSeverity).reversed());

        //Hosts in the order of their most severe token.
        Map<String, List<ReportEntry>> byHost = new LinkedHashMap<>();
        for (ReportEntry entry : withFindings) {
            byHost.computeIfAbsent(hostOf(entry.url()), h -> new ArrayList<>()).add(entry);
        }

        StringBuilder html = new StringBuilder(8192);
        html.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
            .append("<meta http-equiv=\"Content-Security-Policy\" content=\"").append(CSP).append("\">\n")
            .append("<meta name=\"referrer\" content=\"no-referrer\">\n")
            .append("<title>JWT Inspector report</title>\n<style>").append(STYLE).append("</style>\n")
            .append("</head>\n<body>\n<h1>JWT Inspector report</h1>\n")
            .append("<p class=\"meta\">Generated ").append(escape(STAMP.format(generatedAt)))
            .append(" &middot; ").append(withFindings.size()).append(withFindings.size() == 1 ? " token" : " tokens")
            .append(" with findings</p>\n");

        if (includeSecrets) {
            html.append("<p class=\"warning\">This report contains full tokens and cracked secrets. "
                    + "Anyone who has it can use them. Share it only with people who should have that access.</p>\n");
        }
        appendSummary(html, withFindings);

        if (withFindings.isEmpty()) {
            html.append("<p>No tokens with findings.</p>\n");
        }
        for (Map.Entry<String, List<ReportEntry>> host: byHost.entrySet()) {
            html.append("<h2>").append(escape(host.getKey())).append("</h2>\n");
            for (ReportEntry entry : host.getValue()) {
                appendToken(html, entry, includeSecrets);
            }
        }
        html.append("</body>\n</html>\n");
        return html.toString();
    }

    private static void appendSummary(StringBuilder html, List<ReportEntry> entries) {
        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (ReportEntry entry : entries) {
            for (Finding f : entry.findings()) {
                counts.merge(f.severity(), 1, Integer::sum);
            }
        }
        html.append("<p class=\"summary\">");
        Severity[] order = Severity.values();
        for (int i = order.length - 1; i >= 0; i--) {
            Severity s = order[i];
            html.append(badge(s)).append(' ').append(counts.getOrDefault(s, 0)).append("&nbsp;&nbsp; ");
        }
        html.append("</p>\n");
    }

    private static void appendToken(StringBuilder html, ReportEntry entry, boolean includeSecrets) {
        String raw = entry.rawToken();
        String url = includeSecrets ? entry.url() : maskQuery(maskIn(entry.url(), raw));
        String[] parts = raw.split("\\.", -1);

        html.append("<section class=\"token\">\n<p class=\"request\">")
            .append(escape(entry.method())).append(' ').append(escape(url)).append("</p>\n<dl>\n")
            .append("<dt>Found in</dt><dd>").append(escape(entry.source())).append("</dd>\n")
            .append("<dt>Token</dt><dd><code>").append(escape(includeSecrets ? raw : mask(raw))).append("</code></dd>\n")
            .append("<dt>Header</dt><dd><code>").append(escape(decodePart(parts, 0))).append("</code></dd>\n")
            .append("<dt>Claims</dt><dd><code>").append(escape(decodePart(parts, 1))).append("</code></dd>\n");
        if (entry.crackedSecret() != null) {
            String secret = includeSecrets
                    ? entry.crackedSecret()
                    : "cracked (" + entry.crackedSecret().length() + " characters, hidden)";
            html.append("<dt>Secret</dt><dd><code>").append(escape(secret)).append("</code></dd>\n");
        }
        html.append("</dl>\n");

        List<Finding> findings = new ArrayList<>(entry.findings());
        findings.sort(Comparator.comparing(Finding::severity).reversed());
        for (Finding f : findings) {
            html.append("<div class=\"finding\" style=\"border-color:").append(hex(f.severity())).append("\">\n")
                .append("<p>").append(badge(f.severity())).append(" <strong>").append(escape(f.title()))
                .append("</strong></p>\n<p>").append(escape(f.description())).append("</p>\n");
            if (f.evidence() != null && !f.evidence().isBlank()) {
                String evidence = includeSecrets ? f.evidence() : maskIn(f.evidence(), raw);
                if (!includeSecrets && looksLikeUrl(evidence)) {
                    evidence = maskQuery(evidence);
                }
                html.append("<p class=\"evidence\">Evidence: <code>").append(escape(evidence)).append("</code></p>\n");
            }
            if (f.remediation() != null && !f.remediation().isBlank()) {
                html.append("<p class=\"fix\">Fix: ").append(escape(f.remediation())).append("</p>\n");
            }
            html.append("</div>\n");
        }
        html.append("</section>\n");
    }

    /** Makes text safe to place inside HTML elements and quoted attributes. Characters that
     *  change the reading direction (U+202E and friends) or are invisible controls are shown
     *  as [U+202E], so a hostile claim can't make the report display something it doesn't say.
     */
    static String escape(String text) {
        if (text == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(text.length() + 16);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> {
                    if (isHiddenOrDirectional(c)) {
                        out.append(String.format("[U+%04X]", (int) c));
                    }
                    else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }

    /** First 12 and last 6 characters: enough to tell tokens apart, not enough to use one. */
    static String mask(String rawToken) {
        if (rawToken.length() <= 24) {
            return "<hidden>";
        }
        return rawToken.substring(0, 12) + "\u2026" + rawToken.substring(rawToken.length() - 6);
    }

        private static boolean isHiddenOrDirectional(char c) {
        return (c < 0x20 && c != '\n' && c != '\t') || c == 0x7F
                || c == '\u200E' || c == '\u200F'                 // left-to-right / right-to-left marks
                || (c >= '\u202A' && c <= '\u202E')               // embeddings and overrides
                || (c >= '\u2066' && c <= '\u2069');              // isolates
    }

    /**
     * The URL with every query value replaced by an ellipsis, keeping the parameter names
     * (/orders?api_key=...&session=...), and without the #fragment. Query strings often carry
     * other credentials (API keys, session IDs, OAuth codes); a masked report shouldn't show them.
     */
    static String maskQuery(String url) {
        if (url == null) {
            return null;
        }
        int hash = url.indexOf('#');
        String noFragment = hash >= 0 ? url.substring(0, hash) : url;
        int q = noFragment.indexOf('?');
        if (q < 0) {
            return noFragment;
        }
        StringBuilder out = new StringBuilder(noFragment.substring(0, q + 1));
        String[] params = noFragment.substring(q + 1).split("&", -1);
        for (int i = 0; i < params.length; i++) {
            if (i > 0) {
                out.append('&');
            }
            int eq = params[i].indexOf('=');
            out.append(eq >= 0 ? params[i].substring(0, eq + 1) + "\u2026" : params[i]);
        }
        return out.toString();
    }

    private static boolean looksLikeUrl(String text) {
        return text.startsWith("http://") || text.startsWith("https://");
    }

    private static String maskIn(String text, String rawToken) {
        return text == null ? null : text.replace(rawToken, "<token>");
    }

    private static String decodePart(String[] parts, int index) {
        if (index >= parts.length) {
            return "(missing)";
        }
        try {
            return new String(Base64.getUrlDecoder().decode(parts[index]), StandardCharsets.UTF_8);
        }
        catch (IllegalArgumentException e) {
            return "(not valid base64url)";
        }
    }

    private static String hostOf(String url) {
        try {
            String host = URI.create(url).getHost();
            return host != null ? host : "Unknown host";
        }
        catch (IllegalArgumentException | NullPointerException e) {
            return "Unknown host";
        }
    }

    private static Severity highestSeverity(ReportEntry entry) {
        Severity highest = Severity.INFO;
        for (Finding f : entry.findings()) {
            if (f.severity().compareTo(highest) > 0) {
                highest = f.severity();
            }
        }
        return highest;
    }

    private static String badge(Severity s) {
        return "<span class=\"badge\" style=\"background:" + hex(s) + "\">"
                + escape(s.displayName().toUpperCase()) + "</span>";
    }

    private static String hex(Severity s) {
        return String.format("#%06x", s.color().getRGB() & 0xFFFFFF);
    }

    private static final String STYLE = """
            body{font-family:system-ui,sans-serif;max-width:960px;margin:2em auto;padding:0 1em;color:#222;line-height:1.45}
            h1{margin-bottom:.2em}h2{margin-top:2em;border-bottom:1px solid #ddd;padding-bottom:.2em}
            .meta{color:#666}.summary{margin:1em 0}
            .warning{background:#fdecea;border:1px solid #c01010;padding:.6em .8em;border-radius:4px}
            .token{border:1px solid #ddd;border-radius:6px;padding:.8em 1em;margin:1em 0}
            .request{font-family:ui-monospace,monospace;font-weight:600;word-break:break-all;margin-top:0}
            dl{display:grid;grid-template-columns:7em 1fr;gap:.2em .8em;margin:.5em 0 1em}
            dt{color:#666}dd{margin:0}code{font-family:ui-monospace,monospace;font-size:.9em;word-break:break-all;white-space:pre-wrap}
            .finding{border-left:4px solid;padding:.2em .8em;margin:.6em 0}.finding p{margin:.3em 0}
            .badge{color:#fff;font-size:.75em;font-weight:700;padding:.1em .5em;border-radius:3px}
            .evidence{color:#555}.fix{color:#335f85;font-style:italic}
            @media print{.token{break-inside:avoid}}
            """;
}
