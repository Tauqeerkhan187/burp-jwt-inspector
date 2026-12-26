
package com.tk.jwtinspector.detection;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.tk.jwtinspector.detection.analysis.Finding;
import com.tk.jwtinspector.detection.analysis.TokenAnalyzer;

import javax.swing.SwingUtilities;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Comparator;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Author: TK
 * Date: 07-05-2026
 * Purpose: Thread-safe store of detected tokens, deduplicated by raw token and
 * ordered by when each was last seen. Holds at most MAX_TOKENS: when full, the
 * token seen least recently is evicted together with its findings, cracked
 * secret and replay baseline, so neither a hostile site nor a long session can
 * grow Burp's memory without limit.
 *
 * Detection runs on Burp's proxy threads. Listeners are notified on the Swing
 * EDT, in batches: a burst of tokens costs one EDT task, not one per token.
 */
public class TokenStore {

    /** Most tokens kept at once. */
    public static final int MAX_TOKENS = 1000;

    /** Store changes, delivered on the Swing EDT. */
    public interface Listener {
        void added(DetectedToken token);
        void removed(DetectedToken token);
        void cleared();
    }

    // Insertion-ordered, and a re-sighted token is moved to the end, so the first
    // entry is always the one seen least recently: the next to be evicted.
    // All writes to every map below happen while holding this map's lock, so a
    // token and its findings, secret and baseline are added and removed together.
    private final Map<String, DetectedToken> tokens = new LinkedHashMap<>();
    private final Map<String, List<Finding>> findingsByToken = new ConcurrentHashMap<>();
    private final Map<String, String> crackedSecrets = new ConcurrentHashMap<>();
    // rawToken -> latest GET the server accepted it on (see BaselinePolicy)
    private final Map<String, HttpRequest> baselines = new ConcurrentHashMap<>();
    private final RequestBudget requestBudget = new RequestBudget();

    private final List<Listener> listeners = new CopyOnWriteArrayList<>();
    private final Queue<Runnable> pendingEvents = new ConcurrentLinkedQueue<>();
    private final AtomicBoolean flushScheduled = new AtomicBoolean(false);

    private volatile TokenAnalyzer analyzer;

    public void setAnalyzer(TokenAnalyzer analyzer) {
        this.analyzer = analyzer;
    }

    /**
     * Adds a token, or moves an already-known token to "most recently seen" and
     * keeps the latest sighting. A new token is analysed once; if the store is
     * full, the least recently seen token is evicted.
     */
    public void add(DetectedToken token) {
        String raw = token.rawToken();
        boolean isNew;
        DetectedToken evicted = null;
        synchronized (tokens) {
            isNew = tokens.remove(raw) == null;
            tokens.put(raw, token);
            if (isNew && tokens.size() > MAX_TOKENS) {
                Iterator<DetectedToken> oldest = tokens.values().iterator();
                evicted = oldest.next();
                oldest.remove();
                forget(evicted.rawToken());
            }
        }
        if (evicted != null) {
            DetectedToken gone = evicted;
            fire(listener -> listener.removed(gone));
        }
        if (!isNew) {
            return;
        }

        // Analyse outside the lock (it parses the token), then store the result
        // only if the token wasn't evicted in the meantime.
        TokenAnalyzer current = analyzer;
        if (current != null) {
            List<Finding> findings = current.analyze(raw);
            synchronized (tokens) {
                if (tokens.containsKey(raw)) {
                    findingsByToken.merge(raw, findings, TokenStore::mergeFindings);
                }
            }
        }
        fire(listener -> listener.added(token));
    }

    public List<DetectedToken> snapshot() {
        synchronized (tokens) {
            return new ArrayList<>(tokens.values());
        }
    }

    public int size() {
        synchronized (tokens) {
            return tokens.size();
        }
    }

    public List<Finding> findingsFor(String rawToken) {
        return findingsByToken.getOrDefault(rawToken, List.of());
    }

    /**
     * Adds findings about how a token travels (cookie flags, token in a URL) to the
     * ones from its content. A finding whose title is already there is skipped.
     */
    
    public void addFindings(String rawToken, List<Finding> extra) {
        if (extra.isEmpty()) {
            return;
        }
        synchronized (tokens) {
            if (tokens.containsKey(rawToken)) {
                findingsByToken.merge(rawToken, List.copyOf(extra), TokenStore::mergeFindings);
            }
        }
    }

    public void recordCrackedSecret(String rawToken, String secret) {
        synchronized (tokens) {
            if (tokens.containsKey(rawToken)) {
                crackedSecrets.put(rawToken, secret);
            }
        }
    }

    public String crackedSecretFor(String rawToken) {
        return crackedSecrets.get(rawToken);
    }

    /** Records a request on which the server accepted this token. */
    public void recordBaseline(String rawToken, HttpRequest request) {
        synchronized (tokens) {
            if (tokens.containsKey(rawToken)) {
                baselines.put(rawToken, request);
            }
        }
    }

    /**
     * The request to replay when testing a forgery of this token: the latest
     * GET that returned a 2xx page while carrying it, or null if there is none.
     * No fallback to where the token was first seen: that is usually /login or
     * /logout, which redirect and can't tell good tokens from bad.
     */
    public HttpRequest replayRequestFor(DetectedToken token) {
        return baselines.get(token.rawToken());
    }

    public void addListener(Listener listener) {
        listeners.add(listener);
    }

    public void clear() {
        synchronized (tokens) {
            tokens.clear();
            findingsByToken.clear();
            crackedSecrets.clear();
            baselines.clear();
        }
        requestBudget.reset();
        fire(Listener::cleared);
    }

    /** How many requests the extension may still send to each host; Clear resets it. */
    public RequestBudget requestBudget() {
        return requestBudget;
    }

    /** Both lists combined, one finding per title, most severe first. */
    private static List<Finding> mergeFindings(List<Finding> first, List<Finding> second) {
        Map<String, Finding> byTitle = new LinkedHashMap<>();
        for (Finding f : first) {
            byTitle.putIfAbsent(f.title(), f);
        }
        for (Finding f : second) {
            byTitle.putIfAbsent(f.title(), f);
        }
        List<Finding> merged = new ArrayList<>(byTitle.values());
        merged.sort(Comparator.comparing(Finding::severity).reversed());
        return List.copyOf(merged);
    }

    /** Drops everything held for a token. Caller holds the tokens lock. */
    private void forget(String rawToken) {
        findingsByToken.remove(rawToken);
        crackedSecrets.remove(rawToken);
        baselines.remove(rawToken);
    }

    /** Queues an event and makes sure one EDT task will deliver everything queued. */
    private void fire(Consumer<Listener> event) {
        pendingEvents.add(() -> listeners.forEach(event));
        if (flushScheduled.compareAndSet(false, true)) {
            SwingUtilities.invokeLater(this::flushEvents);
        }
    }

    private void flushEvents() {
        flushScheduled.set(false);
        Runnable event;
        while ((event = pendingEvents.poll()) != null) {
            event.run();
        }
    }
}
