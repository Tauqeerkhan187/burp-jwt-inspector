package com.tk.jwtinspector.detection;

import com.nimbusds.jwt.JWTParser;

import java.text.ParseException;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds JWT-shaped strings in arbitrary text (headers, bodies, params)
 * and validates them by attempting structural parse.
 *
 * A JWT is three base64url-encoded segments separated by dots:
 *  header.payload.signature
 * The signature is optional in alg:none tokens, leaving a trailing dot.
 *
 * Shape match is fast; structural validation (parse) catches false positives
 * like base64 image data or random dotted strings.
 */

public class JWTDetector {

    // 3 base64url segments; the last may be empty (alg:none tokens).
    // (?<![A-Za-z0-9_-]) : a token can't start in the middle of a longer base64url run.
    //   Without it, input like "eyJeyJeyJ..." made find() restart at every "eyJ" and
    //   rescan to the end: quadratic time (128 KB took 18 s). Now the scan is linear.
    // {n,}+ and *+ are possessive: no backtracking.
    private static final Pattern JWT_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}+\\.[A-Za-z0-9_-]{2,}+\\.[A-Za-z0-9_-]*+"
            );

    /** Longest token considered. Real JWTs are a few KB at most; bigger candidates are skipped. */
    static final int MAX_TOKEN_LENGTH = 16 * 1024;

    
    /** Most distinct tokens returned from one piece of text. */
    static final int MAX_TOKENS_PER_TEXT = 20;


    /**
     * Extracts all JWT-shaped strings from the given text.
     * Returns only structurally valid tokens.
     */
    public java.util.List<String> findTokens(String text) {
        if (text == null || text.isEmpty()) return java.util.List.of();

        // A set: a token repeated in the text counts once towards the limit.
        java.util.Set<String> results = new java.util.LinkedHashSet<>();
        Matcher matcher = JWT_PATTERN.matcher(text);
        while (results.size() < MAX_TOKENS_PER_TEXT && matcher.find()) {
            String candidate = matcher.group();
            if (candidate.length() <= MAX_TOKEN_LENGTH && isStructurallyValid(candidate)) {
                results.add(candidate);
            }
        }
        return java.util.List.copyOf(results);
    }

    /**
     * Confirms a candidate parses as a JWT. We don't verify the signature
     * (we wouldn't have the key), only that the structure is correct.
     */

    private boolean isStructurallyValid(String candidate) {
        try {
            JWTParser.parse(candidate);
            return true;
        } catch (ParseException e) {
            return false;
        }
    }

    /**
     * Checks if a string IS a JWT (vs contains one).
     * Useful when checking individual header vals.
     */
    public boolean isJWT(String value) {
        if (value == null) return false;
        // Strip "Bearer " prefix if present
        String cleaned = value.startsWith("Bearer ") ? value.substring(7) : value;
        return cleaned.length() <= MAX_TOKEN_LENGTH && JWT_PATTERN.matcher(cleaned).matches() && isStructurallyValid(cleaned);
    }

    /**
     * Strips "Bearer " prefix and trims whitespace.
     */
    public static String normalize(String value) {
        if (value == null) return null;
        String trimmed = value.trim();
        return trimmed.startsWith("Bearer ") ? trimmed.substring(7).trim() : trimmed;
    }
}
