package com.tk.jwtinspector.detection.analysis.verify;

import com.nimbusds.jose.util.Base64URL;
import com.tk.jwtinspector.detection.analysis.forge.ForgedToken;
import com.tk.jwtinspector.detection.analysis.forge.TokenForger;
import com.tk.jwtinspector.detection.analysis.jwks.JwksKeys;
import com.tk.jwtinspector.detection.analysis.verify.VerdictClassifier.Observed;
import com.tk.jwtinspector.detection.analysis.verify.VerificationResult.Verdict;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Author: TK
 * Date: 02-01-2027
 * Purpose: End-to-end test of the oracle against the deliberately vulnerable demo
 * (demo/): forges with the real TokenForger, collects the five responses in the
 * oracle's own order and classifies them with the real VerdictClassifier. Every
 * attack must be ACCEPTED on the vulnerable instances and must fail on the secure
 * ones. Runs only with JWT_DEMO=1 and the demo up:
 *
 *     cd demo && docker compose up -d --wait && cd .. && JWT_DEMO=1 ./gradlew test
 */
@EnabledIfEnvironmentVariable(named = "JWT_DEMO", matches = "1")
class DemoOracleTest {

    private static final int VULN_HS = 8001, VULN_RS = 8002, SECURE_HS = 8003, SECURE_RS = 8004;
    private static final String WEAK_SECRET = "your-256-bit-secret";
    private static final String KID_TRAVERSAL = "../../../../../../../dev/null";

    // Doesn't follow redirects, like Burp: a 302 to /login must stay a 302.
    private static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5)).build();

    private final TokenForger forger = new TokenForger();

    @Test
    void algNone() {
        for (int port : new int[] {VULN_HS, VULN_RS, SECURE_HS, SECURE_RS}) {
            String real = login(port);
            String forged = forged(forger.forgeAlgNone(real));
            Verdict expected = vulnerable(port) ? Verdict.ACCEPTED : Verdict.REJECTED;
            assertEquals(expected, verify(port, "/", real, forged), "alg:none on / at " + port);
            assertEquals(expected, verify(port, "/my-account", real, forged), "alg:none on /my-account at " + port);
        }
    }

    @Test
    void kidInjection_withAnEmptySecret() {
        for (int port : new int[] {VULN_HS, SECURE_HS}) {
            String real = login(port);
            String forged = forged(forger.forgeKidInjection(real, KID_TRAVERSAL, ""));
            assertEquals(vulnerable(port) ? Verdict.ACCEPTED : Verdict.REJECTED, verify(port, "/", real, forged));
        }
    }

    @Test
    void weakSecret_claimTamperingOpensTheAdminPanel() {
        String real = login(VULN_HS);
        String forged = forged(forger.forgeClaimTamper(real, asAdministrator(real), WEAK_SECRET));
        assertEquals(Verdict.ACCEPTED, verify(VULN_HS, "/admin", real, forged));

        // The secure instance doesn't use the weak secret. A page the real token can't open
        // can't prove a rejection, so /admin is INCONCLUSIVE there, and / decides.
        real = login(SECURE_HS);
        forged = forged(forger.forgeClaimTamper(real, asAdministrator(real), WEAK_SECRET));
        assertEquals(Verdict.INCONCLUSIVE, verify(SECURE_HS, "/admin", real, forged));
        assertEquals(Verdict.REJECTED, verify(SECURE_HS, "/", real, forged));
    }

    @Test
    void algConfusion_withThePublicKeyFromTheJwks() throws Exception {
        for (int port : new int[] {VULN_RS, SECURE_RS}) {
            String real = login(port);
            String pem = JwksKeys.toPem(JwksKeys.selectKey(body(port, "/.well-known/jwks.json"), JwksKeys.kidOf(real)));
            String forged = forged(forger.forgeAlgConfusion(real, pem, null));
            assertEquals(vulnerable(port) ? Verdict.ACCEPTED : Verdict.REJECTED, verify(port, "/", real, forged));
        }
    }

    @Test
    void jwkInjection() throws Exception {
        for (int port : new int[] {VULN_HS, VULN_RS, SECURE_HS, SECURE_RS}) {
            String real = login(port);
            String forged = forged(forger.forgeJwkInjection(real, TokenForger.newAttackerKey(), null));
            assertEquals(vulnerable(port) ? Verdict.ACCEPTED : Verdict.REJECTED, verify(port, "/", real, forged),
                    "JWK injection at " + port);
        }
    }

    @Test
    void publicPageWithRotatingContent_almostAlwaysInconclusive() {
        // /tips ignores the token and shows a random tip. All five loads can still line up
        // by chance like a stable logged-in and logged-out page (under 1 check in 100), so
        // this allows 3 misses in 50; 1.4.1 missed about 17.
        String real = login(VULN_HS);
        String forged = forged(forger.forgeAlgNone(real));
        int wrong = 0;
        for (int i = 0; i < 50; i++) {
            if (verify(VULN_HS, "/tips", real, forged) != Verdict.INCONCLUSIVE) {
                wrong++;
            }
        }
        assertTrue(wrong <= 3, wrong + " of 50 checks on /tips weren't INCONCLUSIVE");
    }

    // The oracle, exactly as ForgeVerifier runs it, with java.net.http in place of Burp.

    private static Verdict verify(int port, String page, String realToken, String forgedToken) {
        String broken = TokenForger.withBrokenSignature(realToken);
        return Observations.collect(() -> observe(port, page, realToken),
                () -> observe(port, page, broken), () -> observe(port, page, forgedToken)).verdict();
    }

    private static Observed observe(int port, String page, String token) {
        HttpResponse<byte[]> r = send(HttpRequest.newBuilder(url(port, page))
                .header("Cookie", "session=" + token).GET().build());
        return new Observed(r.statusCode(), r.body().length, PageWords.of(r.body()));
    }

    // Demo helpers

    private static boolean vulnerable(int port) {
        return port == VULN_HS || port == VULN_RS;
    }

    private static String login(int port) {
        HttpResponse<byte[]> r = send(HttpRequest.newBuilder(url(port, "/login"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("username=wiener&password=peter")).build());
        String cookie = r.headers().firstValue("Set-Cookie").orElseThrow(
                () -> new AssertionError("no session cookie from port " + port + ": is the demo up?"));
        return cookie.substring(cookie.indexOf('=') + 1, cookie.indexOf(';'));
    }

    private static String body(int port, String page) {
        return new String(send(HttpRequest.newBuilder(url(port, page)).GET().build()).body(), StandardCharsets.UTF_8);
    }

    /** The token's payload with sub changed from wiener to administrator. */
    private static String asAdministrator(String token) {
        String payload = Base64URL.from(token.split("\\.")[1]).decodeToString();
        assertTrue(payload.contains("\"sub\":\"wiener\""), payload);
        return payload.replace("\"sub\":\"wiener\"", "\"sub\":\"administrator\"");
    }

    private static String forged(ForgedToken f) {
        assertTrue(f.success(), f.errorMessage());
        return f.forgedToken();
    }

    private static URI url(int port, String page) {
        return URI.create("http://127.0.0.1:" + port + page);
    }

    private static HttpResponse<byte[]> send(HttpRequest request) {
        try {
            return HTTP.send(request, HttpResponse.BodyHandlers.ofByteArray());
        } catch (IOException e) {
            throw new AssertionError("demo not reachable: " + request.uri(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError("interrupted", e);
        }
    }
}
