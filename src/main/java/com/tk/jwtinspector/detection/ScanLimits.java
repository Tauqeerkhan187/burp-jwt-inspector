package com.tk.jwtinspector.detection;

import java.util.Locale;

/**
 * Author: TK
 * Date: 12-12-2026
 * Purpose: Decides which message bodies the passive scanner reads. Bodies over
 * MAX_BODY_BYTES and binary content (images, fonts, media, archives, PDFs) are
 * skipped, so a large download or a hostile response can't make Burp's proxy
 * thread convert megabytes to text and scan them. Unknown types are scanned:
 * JWTs turn up in all kinds of text.
 */

final class ScanLimits {

    /** Bodies larger than this are not scanned. JWTS live in small API and page responses. */
    static final int MAX_BODY_BYTES = 2 * 1024 * 1024;

    private ScanLimits() {  }

    static boolean shouldScanBody(String contentType, int length) {
        if (length <= 0 || length > MAX_BODY_BYTES) return false;
        if (contentType == null) return true;
        String type = contentType.toLowerCase(Locale.ROOT);
        return !(type.startsWith("image/") || type.startsWith("audio/") || type.startsWith("video/")
                || type.startsWith("font/") || type.contains("octet-stream") || type.contains("zip")
                || type.contains("pdf") || type.contains("protobuf") || type.contains("wasm"));
    }
}
