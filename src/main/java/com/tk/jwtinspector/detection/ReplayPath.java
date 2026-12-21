package com.tk.jwtinspector.detection;

/**
 * Author: TK
 * Date: 21-12-2026
 * Purpose: Checks a page the user typed in as the one to replay for Verify,
 * e.g. /admin instead of /my-account?id=wiener after changing sub. Only the
 * path changes: the host, method (GET) and headers stay those of a request
 * that accepted the real token. The same deny list as recorded baselines
 * applies, and anything that could break out of the request line (spaces,
 * CR/LF, other control characters) is refused.
 */

public final class ReplayPath {

    static final int MAX_LENGTH = 2048;

    private ReplayPath() {  }

    /** Why this path can't be replayed, or null if it can. */
    public static String problemWith(String path) {
        if (path == null || path.isBlank()) {
            return "Enter the page to replay, e.g. /my-account.";
        }
        
        if (!path.startsWith("/") || path.startsWith("//")) {
            return "The page to replay must be a path on the same site, starting with a single /.";
        }
        
        if (path.length() > MAX_LENGTH) {
            return "The page to replay is longer than " + MAX_LENGTH + " characters.";
        }

        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c <= 0x20 || c >= 0x7F) {
                return "The page to replay can only contain printable ASCII without spaces. "
                        + "Percent-encode anything else, e.g. a space as %20.";
            }
        }
        
        if (!BaselinePolicy.isSafeToReplay(path)) {
            return "Won't replay this page: its path suggests it changes something "
                    + "(logout, delete, reset...). Test it by hand in Repeater.";

        }
        return null;
    }
}
