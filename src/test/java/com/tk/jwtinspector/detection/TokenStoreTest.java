package com.tk.jwtinspector.detection;

import com.tk.jwtinspector.detection.analysis.Finding;
import com.tk.jwtinspector.detection.analysis.Severity;

import burp.api.montoya.http.message.requests.HttpRequest;
import org.junit.jupiter.api.Test;

import javax.swing.SwingUtilities;
import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 12-12-2026
 * Purpose: Tests for TokenStore's limits (security review TK-02 / JWT-02): it
 * never holds more than MAX_TOKENS, evicts the least recently seen token together
 * with its secret and replay baseline, and keeps listeners in step.
 */

class TokenStoreTest {

    private static DetectedToken token(String raw) {
        return new DetectedToken(raw, DetectedToken.TokenSource.REQUEST_HEADER, "Cookie",
                "GET", "https://example.test/", Instant.now(), null);
    }

    /** A stand-in request: the store only keeps it, it never calls it. */
    private static HttpRequest anyRequest() {
        return (HttpRequest) Proxy.newProxyInstance(HttpRequest.class.getClassLoader(),
                new Class<?>[]{HttpRequest.class}, (proxy, method, args) -> null);
    }

    private static void addNewTokens(TokenStore store, String prefix, int count) {
        for (int i = 0; i < count; i++) {
            store.add(token(prefix + i));
        }
    }

    @Test
    void neverHoldsMoreThanTheLimit() {
        TokenStore store = new TokenStore();
        addNewTokens(store, "t", TokenStore.MAX_TOKENS + 50);
        assertEquals(TokenStore.MAX_TOKENS, store.size());
    }

    @Test
    void evictsLeastRecentlySeenToken_withItsSecretAndBaseline() {
        TokenStore store = new TokenStore();
        store.add(token("old"));
        store.recordCrackedSecret("old", "secret1");
        store.recordBaseline("old", anyRequest());

        addNewTokens(store, "t", TokenStore.MAX_TOKENS);   // one more than fits: "old" goes

        assertTrue(store.snapshot().stream().noneMatch(t -> t.rawToken().equals("old")));
        assertNull(store.crackedSecretFor("old"));
        assertNull(store.replayRequestFor(token("old")));
    }

    @Test
    void seeingATokenAgain_protectsItFromEviction() {
        TokenStore store = new TokenStore();
        store.add(token("keep"));
        store.recordCrackedSecret("keep", "secret1");
        addNewTokens(store, "t", TokenStore.MAX_TOKENS - 1);   // now full
        store.add(token("keep"));                               // seen again: most recent
        store.add(token("one-more"));                           // evicts t0, not "keep"

        assertEquals("secret1", store.crackedSecretFor("keep"));
        assertTrue(store.snapshot().stream().noneMatch(t -> t.rawToken().equals("t0")));
    }

    @Test
    void listenersHearEveryAddAndEviction() throws Exception {
        TokenStore store = new TokenStore();
        AtomicInteger added = new AtomicInteger();
        AtomicInteger removed = new AtomicInteger();
        store.addListener(new TokenStore.Listener() {
            @Override public void added(DetectedToken t) { added.incrementAndGet(); }
            @Override public void removed(DetectedToken t) { removed.incrementAndGet(); }
            @Override public void cleared() { }
        });

        addNewTokens(store, "t", TokenStore.MAX_TOKENS + 5);
        SwingUtilities.invokeAndWait(() -> { });   // let the queued EDT task deliver the events

        assertEquals(TokenStore.MAX_TOKENS + 5, added.get());
        assertEquals(5, removed.get());
    }

    @Test
    void addFindings_mergesWithoutDuplicates_mostSevereFirst() {
        TokenStore store = new TokenStore();
        store.add(token("tok"));
        List<Finding> cookie = List.of(
                new Finding(Severity.LOW, "Token cookie without SameSite", "d", "r", "e"),
                new Finding(Severity.MEDIUM, "Token cookie without HttpOnly", "d", "r", "e"));

        store.addFindings("tok", cookie);
        store.addFindings("tok", cookie);        // seen again: no duplicates
        store.addFindings("unknown", cookie);    // not in the store: ignored

        List<Finding> findings = store.findingsFor("tok");
        assertEquals(2, findings.size());
        assertEquals(Severity.MEDIUM, findings.get(0).severity());
        assertTrue(store.findingsFor("unknown").isEmpty());
    }

    @Test
    void clear_resetsTheRequestBudget() {
        TokenStore store = new TokenStore();
        store.requestBudget().tryTake("lab.test", 3);
        store.requestBudget().confirm("lab.test");
        store.clear();
        assertEquals(RequestBudget.DEFAULT_LIMIT, store.requestBudget().remaining("lab.test"));
        assertFalse(store.requestBudget().isConfirmed("lab.test"));
    }
}
