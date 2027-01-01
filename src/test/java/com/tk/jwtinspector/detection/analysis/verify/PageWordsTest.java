package com.tk.jwtinspector.detection.analysis.verify;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Set;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 25-12-2026
 * Purpose: Tests for the words a page is compared by: values that change on every
 * request are left out, so two renders of the same page match, and the size of
 * what's read is bounded.
 */

class PageWordsTest {

    @Test
    void htmlIsSplitIntoLowercaseWords() {
        // "a" is left out too: one-letter words say nothing about the page.
        assertEquals(Set.of("href", "logout", "log", "out"), PageWords.of("<a href=\"/logout\">Log out</a>"));
    }

    @Test
    void numbersAndRandomValues_areLeftOut_usernamesKept() {
        Set<String> words = PageWords.of("csrf Xb3kVQ2mFfJtH8yq7oP1z9 count 42 2026-12-25 wiener carlos99");
        assertEquals(Set.of("csrf", "count", "wiener", "carlos99"), words);
    }

    @Test
    void twoRendersOfTheSamePage_match() {
        String page = "<input name=csrf value=%s><p>Your username is: wiener</p><p>Served at %d</p>";
        assertEquals(PageWords.of(String.format(page, "Xb3kVQ2mFfJtH8yq7oP1z9", 1766600000)),
                PageWords.of(String.format(page, "Qa9TT1mZpL0vR4wE8kD2cY", 1766600123)));
    }

    @Test
    void readingIsBounded() {
        StringBuilder huge = new StringBuilder();
        for (int i = 0; i < 20_000; i++) {
            huge.append("w").append((char) ('a' + i % 26)).append((char) ('a' + i / 26 % 26))
                    .append((char) ('a' + i / 676 % 26)).append(' ');
        }
        assertTrue(PageWords.of(huge.toString()).size() <= PageWords.MAX_WORDS);
        byte[] big = new byte[PageWords.MAX_BYTES + 100];
        java.util.Arrays.fill(big, (byte) ' ');
        byte[] tail = " lateword".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(tail, 0, big, big.length - tail.length, tail.length);
        assertFalse(PageWords.of(big).contains("lateword"), "words past MAX_BYTES are not read");
    }

    @Test
    void hexIds_areLeftOut_wordsWithDigitsKept() {
        // Request IDs and UUID pieces differ in every response, even between the broken-signature
        // and forged pages, where loading the real page twice can't see them.
        Set<String> words = PageWords.of("req a3f9c2e1 trace eb72d12a-baa9-4f5a-872f html5 md5 b2b carlos99");
        assertEquals(Set.of("req", "trace", "html5", "md5", "b2b", "carlos99"), words);
    }

    @Test
    void jwtsInThePage_areNotWords() {
        // The demo's export link carries the token: its random pieces ("xK", "Qz") aren't words.
        String token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ3aWVuZXIifQ.xK-Qz_abcDEFghi";
        Set<String> words = PageWords.of("<a href=\"/export?token=" + token + "\">Export my data</a>");
        assertEquals(Set.of("href", "export", "token", "my", "data"), words);
        // An unsigned token ends with its dot, and one at the end of a sentence has one more.
        assertTrue(PageWords.looksLikeJwt("eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."));
        assertTrue(PageWords.looksLikeJwt(token + "."));
        // Ordinary words with dots and dashes still count.
        assertEquals(Set.of("wiener", "example", "com", "log", "out"), PageWords.of("wiener@example.com log-out"));
    }
}
