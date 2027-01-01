package com.tk.jwtinspector.detection.analysis.verify;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Author: TK
 * Date: 25-12-2026
 * Purpose: The words of a response body, for telling a logged-in page from a
 * logged-out one by what it says rather than by its size. Values that change on
 * every request (numbers, CSRF tokens, session IDs, hashes) are left out, so two
 * renders of the same page give the same words.
 *
 * Bounded, because the body comes from the site under test: at most MAX_BYTES of
 * it are read and at most MAX_WORDS distinct words are kept.
 */

final class PageWords {

    static final int MAX_BYTES = 512 * 1024;
    static final int MAX_WORDS = 5000;
    static final int MAX_WORD_LENGTH = 40;

    // Letters and digits mixed, this long or longer: a token, ID or hash, not a word. 
    static final int RANDOM_VALUE_LENGTH = 12;

    //Hex with a digit, this long or longer: a request ID or a piece of a UUID(a3f9c2e1, 4f5a).
    static final int HEX_VALUE_LENGTH = 4;

    private PageWords() {  }


    static Set<String> of(byte[] body) {
        int length = Math.min(body.length, MAX_BYTES);
        return of(new String(body, 0, length, StandardCharsets.UTF_8));

    }

    static Set<String> of(String text) {
        Set<String> words = new HashSet<>();
        int start = -1;
        for (int i = 0; i <= text.length() && words.size() < MAX_WORDS; i++) {
            boolean partOfChunk = i < text.length() && isChunkChar(text.charAt(i));
            if (partOfChunk && start < 0) {
                start = i;
            }
            else if (!partOfChunk && start >= 0) {
                String chunk = text.substring(start, i);
                if (!looksLikeJwt(chunk)) {
                    addWords(words, chunk);
                }
                start = -1;
            }
        }
        return words;
    }

    /** Letters, digits and the extra characters a JWT is made of: - _ and the dots. */
    
    private static boolean isChunkChar(char c) {
        return Character.isLetterOrDigit(c) || c == '-' || c == '_' || c == '.';
    }

    /**
     * A JWT in the page (in a link, a hidden field, a script) is the token itself, not what
     * the page says. Its random pieces would otherwise count as words, and a page loaded
     * with another token would seem to say something else.
     */

    static boolean looksLikeJwt(String chunk) {
        return chunk.startsWith("eyJ") && chunk.chars().filter(c -> c == '.').count() >= 2;
    }

    /** The words of one chunk: runs of letters and digits, as before. */
    private static void addWords(Set<String> words, String chunk) {
        int start = -1;
        for (int i = 0; i <= chunk.length() && words.size() < MAX_WORDS; i++) {
            boolean partOfWord = i < chunk.length() && Character.isLetterOrDigit(chunk.charAt(i));
            if (partOfWord && start < 0) {
                start = i;
            }
            else if (!partOfWord && start >= 0) {
                addIfWord(words, chunk.substring(start, i));
                start = -1;
            }
        }
    }

    private static void addIfWord(Set<String> words, String candidate) {
        if (candidate.length() < 2 || candidate.length() > MAX_WORD_LENGTH) {
            return;
        }
        boolean hasLetter = false;
        boolean hasDigit = false;
        boolean allHex = true;
        for (int i = 0; i < candidate.length(); i++) {
            char c = candidate.charAt(i);
            hasLetter |= Character.isLetter(c);
            hasDigit |= Character.isDigit(c);
            allHex &= Character.digit(c, 16) >= 0;

        }
        if (!hasLetter) {
            return;             // Numbers, timestamps, counters.
        }
        if (hasDigit && candidate.length() >= RANDOM_VALUE_LENGTH) {
            return;             // CSRF tokens, session IDs, and hashes.
        }
        if (hasDigit && allHex && candidate.length() >= HEX_VALUE_LENGTH) {
            return;            // Request IDs, UUID pieces.
        }
        words.add(candidate.toLowerCase(Locale.ROOT));
    }

}
