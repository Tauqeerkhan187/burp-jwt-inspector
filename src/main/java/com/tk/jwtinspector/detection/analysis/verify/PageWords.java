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
            boolean partOfWord = i < text.length() && Character.isLetterOrDigit(text.charAt(i));
            if (partOfWord && start < 0) {
                start = i;
            }
            else if (!partOfWord && start >= 0) {
                addIfWord(words, text.substring(start, i));
                start = -1;
            }
        }
        return words;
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
