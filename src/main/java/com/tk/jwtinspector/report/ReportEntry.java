package com.tk.jwtinspector.report;

import com.tk.jwtinspector.detection.analysis.Finding;

import java.util.List;

/**
 * Author: TK
 * Date: 17-12-2026
 * Purpose: Everything the HTML report needs about one token, as plain values,
 * so the report can be built and tested without Burp or Swing.
 *
 * @param rawToken      the full encoded JWT
 * @param method        HTTP method of the request that carried it
 * @param url           URL of that request
 * @param source        where it was found, e.g. "Request header: Authorization"
 * @param findings      its findings (content and transport)
 * @param crackedSecret the cracked HMAC secret, or null if not cracked
 */

public record ReportEntry(String rawToken,
                          String method,
                          String url,
                          String source,
                          List<Finding> findings,
                          String crackedSecret) {
    public ReportEntry {
        findings = findings == null ? List.of() : List.copyOf(findings);

    }
}
