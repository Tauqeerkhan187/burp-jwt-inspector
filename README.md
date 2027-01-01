![CI](https://github.com/Tauqeerkhan187/burp-jwt-inspector/actions/workflows/ci.yml/badge.svg) ![Release](https://img.shields.io/github/v/release/Tauqeerkhan187/burp-jwt-inspector)

# Burp JWT Inspector

A Burp Suite extension that automates the full JWT attack chain — **detect, analyse, crack, forge, verify, replay** — from inside the proxy. Designed to take the friction out of JWT security testing, to teach as it goes, and to stay safe against the hostile sites it's pointed at.

![Demo: alg:none rejected, public key recovered with sig2n, algorithm-confusion token accepted](docs/demo.gif)

*PortSwigger's "JWT authentication bypass via algorithm confusion with no exposed key" lab: the alg:none forgery is rejected, the server's RSA public key is recovered from two captured tokens with sig2n, and the re-signed token is verified **ACCEPTED** against the live server — all from the extension's UI.*

---

## What it does

- **Passively detects** JWTs in every request and response Burp proxies — Authorization headers, cookies, custom auth headers, query parameters, request and response bodies.

- **Analyses** every token against seven vulnerability checks with severity-ranked findings: `alg:none`, weak algorithm, missing expiration, long lifetime, `kid` injection patterns, key-source headers (`jku`, `x5u`, `jwk`, `x5c`), missing standard claims. It also checks **how each token travels**: cookies that carry it without `HttpOnly`, `Secure` or `SameSite`, and tokens sent in URLs.

- **Cracks** HMAC secrets offline at over a million attempts per second against a bundled 103,793-entry wordlist of real-world leaks (Wallarm's `jwt.secrets.list` merged with framework defaults). Custom wordlists supported via the Browse button.

- **Forges** five attacks from any detected token:
  - `alg:none` signature stripping
  - `kid` header injection (path traversal, SQL and shell payloads)
  - claim tampering, re-signed with a known (typically cracked) HMAC secret
  - **algorithm confusion** (RS256 → HS256), with the server's public key fetched from its JWKS in one click — or, when it publishes none, **recovered from two captured tokens with sig2n**
  - **JWK header injection**, signing with a generated key pair and embedding its public half in the header

- **Verifies** each forged token against the live server. It sends the real token, the real token with a broken signature, the forged token, and the real token again, and reports **ACCEPTED** only when the forged token behaves like the real one *and* the server refuses the broken signature. It compares what the pages say, not just their size: where a broken signature gets the logged-out page, the forged page must show what only the real token's page shows, such as the username. A token forged for another user also counts as ACCEPTED when it opens a page the real token is refused, such as `/admin`. Everything else is **REJECTED** or **INCONCLUSIVE** — never "HTTP 200 means success".

- **Replays** forged tokens straight into Burp's Repeater with one click, substituting the forged token wherever the request carries the original.

- **Exports an HTML report** of every token with findings, grouped by host and sorted by severity, with decoded claims, evidence and fixes. Tokens are shortened, query values and cracked secrets hidden unless you tick *Include full tokens and secrets*, and the file is readable only by you. Every value from the traffic is HTML-escaped and the page's Content-Security-Policy allows no scripts, so a hostile token can't attack whoever opens the report.

- **Stays safe against hostile targets.** Detection runs in linear time with size and count limits, memory use is bounded, and requests are only replayed when you click, after you confirm the host, at most 60 per host, only as GETs to pages that accepted the token, and never to paths like logout or delete, even percent-encoded. See [SECURITY.md](SECURITY.md) for the threat model and the independent security reviews.

## Why this exists

Existing Burp extensions for JWT analysis (notably PortSwigger's "JWT Editor") cover encoding and signing well but require the operator to manually orchestrate the workflow: copy a token out, paste into a cracker, copy the secret back, hand-edit claims, paste back into Repeater, and then judge by eye whether the attack worked.

This extension collapses that workflow into the proxy. Token detection is automatic, analysis surfaces findings against the standard JWT vulnerability classes, cracking and forging are wired together so the cracked secret pre-fills the forge dialog, and the forged token can be sent to Repeater in one click. A built-in oracle then checks whether the server actually accepted it. The goal is to reduce a 5-minute attack chain to under 30 seconds and to let the operator concentrate on the target rather than the tooling.

The findings panel and forge dialog also include short pedagogical notes — *when* each attack works, what server behaviour it targets — so the tool functions as a learning resource as well as an attack utility.

## Screenshots

### JWT Inspector tab
Detection, decoded header/payload/signature, severity-ranked findings, action buttons.

![JWT Inspector tab with findings](docs/screenshots/02-jwt-inspector-tab.png)

### Crack dialog
Off-EDT cracking with live progress, attempts per second, and cancellation. The screenshot shows 103,793 candidates exhausted in 59 milliseconds against an HS384 token (1.76M attempts/sec on a Kali VM with 4 cores).

![Crack dialog showing 1.76M attempts/sec](docs/screenshots/03-crack-dialog-performance.png)

### Forge dialog
Five tabs, one per attack, each with Generate, Copy, Send to Repeater and **Verify on server**. The Modify claims tab pre-fills with the original payload and the cracked secret (if available), so the user can edit a single claim and re-sign in seconds.

![Forge dialog with payload tamper and cracked secret](docs/screenshots/04-forge-dialog-modify-claims.png)

### Send to Repeater
One-click replay: the forged token is substituted into the request and a named Repeater tab is opened.

![Forge dialog with Send to Repeater button](docs/screenshots/05-forge-with-send-to-repeater.png)

---

## Quickstart

### Requirements
- Burp Suite Community or Professional (developed and tested on 2026.10)
- Java 21+ (for building from source only — the prebuilt JAR runs on Burp's bundled JRE)
- Docker, only for recovering a public key with sig2n

### Run the prebuilt JAR

1. Download `jwt-inspector-1.5.0.jar` from the [Releases](../../releases) page. Releases are built by GitHub Actions from the tagged commit; check the SHA-256 in the release notes (`sha256sum jwt-inspector-1.5.0.jar`) and that GitHub built it from this repository: `gh attestation verify jwt-inspector-1.5.0.jar -R Tauqeerkhan187/burp-jwt-inspector`.
2. In Burp: *Extensions → Installed → Add → Java →* select the JAR.
3. Confirm the *Output* tab shows `JWT Inspector 1.5.0 loaded successfully.`, followed by the loaded checks and attacks.
4. A new top-level tab `JWT Inspector` appears.

### Build from source

```bash
git clone https://github.com/Tauqeerkhan187/burp-jwt-inspector.git
cd burp-jwt-inspector
./gradlew clean build
# Output: build/libs/jwt-inspector-1.5.0.jar
```

The build uses Gradle Kotlin DSL with the Shadow plugin to produce a self-contained JAR, including Nimbus JOSE+JWT and the bundled wordlist. The Gradle download is pinned by checksum.

### Use it

1. Browse a JWT-using site through Burp's proxy, and open at least one page that needs login.
2. Open the *JWT Inspector* tab. Detected tokens appear in the left list with a severity badge derived from the worst finding.
3. Click a token. The detail panel shows the decoded header, payload and signature, plus the findings.
4. **Crack secret**: opens the cracking dialog (HMAC tokens only). The bundled wordlist runs to completion in under a second on most hardware.
5. **Forge attack**: opens the five-tab forging dialog. On the alg-confusion tab, **Fetch key from server** fills in the public key from the server's JWKS; if there is none, **Recover key (sig2n)** walks you through recovering it from two captured tokens.
6. **Generate**, then **Verify on server**. Generate shows which page Verify will replay, and you can change it in **Page to replay** at the top of the dialog: after changing `sub`, for example, to `/admin`. The first time for each host, Verify asks before it sends anything. The verdict names the page again with the three responses it compared.
7. **Send to Repeater**: opens the forged request in Repeater for further manual testing.
8. **Export report…** (above the token list): saves an HTML report of every token with findings. Leave *Include full tokens and secrets* unticked for a report you can share.

---

## Architecture

```text
src/main/java/com/tk/jwtinspector/
├── JWTInspectorExtension.java        BurpExtension entry point; wires subsystems
├── detection/
│   ├── DetectedToken.java            Record: token + source + originating HttpRequest
│   ├── JWTDetector.java              Linear-time regex + Nimbus structural validation
│   ├── ScanLimits.java               Which bodies are scanned (size, binary types)
│   ├── BaselinePolicy.java           Which pages may be replayed (GET, 2xx, no risky paths)
│   ├── ReplayPath.java               Checks a page typed in as the one to replay
│   ├── RequestBudget.java            At most 60 requests per host; who was confirmed
│   ├── ProxyHttpHandler.java         Read-only proxy hook (request + response)
│   └── TokenStore.java               Bounded LRU store, batched EDT events, secrets, baselines
└── detection/analysis/
    ├── Finding.java, Severity.java   Finding record and severity scale
    ├── VulnerabilityCheck.java       Stateless interface; never throws
    ├── TokenAnalyzer.java            Runs all checks; severity-sorted findings
    ├── checks/                       AlgNone, WeakAlgorithm, MissingExpiration,
    │                                 LongLifetime, KidInjection, KeySourceHeader,
    │                                 MissingClaims, Transport (cookie flags, token in URL)
    ├── crack/
    │   ├── CrackResult.java          FOUND / NOT_FOUND / CANCELLED / ERROR
    │   ├── WordlistLoader.java       Bundled and user-supplied wordlists
    │   ├── SecretCracker.java        Parallel javax.crypto.Mac, constant-time compare
    │   └── CrackingService.java      Holds wordlist; factory for crackers
    ├── forge/
    │   ├── ForgeAttack.java          ALG_NONE, KID_INJECTION, CLAIM_TAMPER,
    │   │                             ALG_CONFUSION, JWK_INJECTION
    │   ├── ForgedToken.java          Record with success/warnings/error
    │   ├── JwtHeader.java            Parse / edit / re-encode headers as JSON
    │   └── TokenForger.java          Stateless forging engine; broken-signature control tokens
    ├── jwks/
    │   ├── JwksKeys.java             JWKS URLs, kid-matched key selection, JWK → PEM
    │   ├── JwksFetcher.java          Downloads a JWKS through Burp
    │   └── Sig2nSupport.java         sig2n command, partner-token choice, output parsing
    └── verify/
        ├── VerdictClassifier.java    Pure decision logic: real vs. broken vs. forged
        ├── PageWords.java            A page's words, without numbers, random values and JWTs
        ├── Observations.java         The five responses of one check, in the oracle's order
        ├── ForgeVerifier.java        Sends the five requests through Burp
        └── VerificationResult.java   Verdict + status codes + body sizes

src/main/java/com/tk/jwtinspector/report/
├── ReportEntry.java                  One token as plain values: findings, secret, source
└── HtmlReport.java                   Self-contained report: escaping, strict CSP, masking

src/main/java/com/tk/jwtinspector/ui/
├── JWTInspectorTab.java              Top-level tab; split pane
├── TokenListPanel.java               Left list with severity badges
├── TokenDetailPanel.java             Right detail view; owns action buttons
├── FindingsPanel.java                Severity-coloured finding cards
├── CrackDialog.java                  SwingWorker progress dialog
├── ForgeDialog.java                  Five-tab forge dialog: Repeater, Verify, JWKS fetch
├── KeyRecoveryDialog.java            sig2n walkthrough; tests each candidate key
├── ReportExporter.java               Export button: save dialog, tick box, writes the report
├── RequestGuard.java                 Asks before sending to a host; enforces the budget
├── TokenSubstitution.java            Swaps the forged token into a request; safety checks
├── StatusArea.java                   Wrapping, selectable status line
└── WidthTrackingPanel.java           Scrollable panel so tab content never collapses

src/test/java/                         125 JUnit tests (see Testing)

src/main/resources/
├── META-INF/services/burp.api.montoya.BurpExtension
└── wordlists/jwt-secrets-combined.txt   103,793 entries
```

### Notable engineering decisions

- **Read-only proxy hook.** `ProxyHttpHandler` returns `continueWith` for every request and response. The extension never modifies, drops, or intercepts live traffic, and passive scanning never sends a request of its own.

- **Built for hostile input.** Everything on the proxy thread is bounded, because the sites being tested control what it parses. The JWT pattern can't start a match inside a longer base64url run, which keeps the scan linear (a crafted 128 KB response used to take 18 s; 1 MB now takes ~40 ms). Bodies over 2 MB and binary types aren't scanned, each header or body yields at most 20 tokens, and the store keeps at most 1000 tokens, evicting the least recently seen together with everything held for it.

- **A differential oracle with a negative control.** A forged token that fails often still gets HTTP 200, with the logged-out version of the page. `ForgeVerifier` sends the real token, the real token with a broken signature, the forged token, and the real token again. `VerdictClassifier` reports ACCEPTED only if the forged token matches the real one while the broken signature is refused — a 401/403, a redirect, or a different page. If the broken signature gets the same page, the page doesn't check the token; if it gets a 5xx or 429, the server failed rather than refused. Both are INCONCLUSIVE. One more rule covers tokens forged for another user: when the real token and the broken signature are both refused but the forged token gets in (wiener's token on `/admin`, forged with `sub=administrator`), the server accepted the forged identity.

- **Pages judged by what they say.** Sizes alone mislead: a logged-out page can be within a few bytes of the logged-in one (the lab's home page differs only by `?id=wiener`). When the broken signature gets a normal page, `PageWords` reduces each page to its words, without numbers, random values like CSRF tokens and request IDs, and JWTs (a page that shows its own token would otherwise say something new for every token). The real page and the broken signature's page are each loaded twice: if either one's words change by themselves (a rotating banner, "3 minutes ago"), two loads can't show everything that rotates, so the words aren't used and only status and size decide. The words only the real token's page has (the username, "Log out") must be on the forged page, and the logged-out page's own words must not. REJECTED needs the forged page to *be* the logged-out one; a page with new words (another user's, or an error) stays INCONCLUSIVE. Verdicts decided this way name the words that decided them.

- **Never replay something that changes state.** The oracle replays the latest GET that returned a 2xx HTML or JSON page with the real token, recorded as traffic passes through. POST requests, the login or logout that issued a token, and paths containing words like `delete`, `logout`, `reset` or `confirm` are never replayed, and the full target URL is shown before and after every check. A page you type in yourself as the one to replay gets the same deny list, must stay on the same site, and may not contain spaces or control characters, which could otherwise inject headers into the request.

- **A request budget, and a question first.** Every request the extension sends on its own goes through `RequestGuard`: before the first requests to a host it names the host and says they carry the real token, and each host gets at most 60 requests until you clear the token list. Key recovery asks once for all candidates but takes from the budget per candidate, so an early hit leaves the rest unused.

- **`javax.crypto.Mac` rather than Nimbus' `MACVerifier` for cracking.** Nimbus' verifier enforces RFC 7518 minimum key sizes (32 bytes for HS256), which rejects short candidate secrets like `secret` before they're even tested. Cracking uses raw `Mac` so short HMAC keys go through. The signing input and target signature are computed once per token; only the MAC re-keying happens per candidate.

- **Parallel cracking with constant-time comparison.** `Runtime.getRuntime().availableProcessors()` workers each maintain their own `Mac` instance and use `MessageDigest.isEqual` to defeat timing side-channels in the final compare. Measured ~1.76M attempts/sec on a 4-core Kali VM.

- **JSON-based header editing, not regex.** Headers are parsed, edited and re-serialised through Nimbus' `JSONObjectUtils` (`JwtHeader`). An earlier regex approach passed user-supplied `kid` values into `Matcher` replacement strings, where `$` and `\` are special, so the tool's own suggested `$(id)` payload crashed the forge.

- **sig2n key recovery, checked by the oracle.** Recovering an RSA public key from two signatures (the `rsa_sign2n` technique) is heavy big-number maths — a pure-Java spike took minutes per candidate — so the tool drives PortSwigger's `sig2n` Docker image instead. It picks a partner token from the same host, algorithm, `kid` and issuer, parses every candidate X.509 key from the output, and lets the oracle pick the one the server accepts, instead of guessing.

- **Pure logic separated from Burp-facing code.** Decision logic lives in classes with no Burp behaviour (`TokenForger`, `JwtHeader`, `VerdictClassifier`, `JwksKeys`, `Sig2nSupport`, `BaselinePolicy`, `ScanLimits`, `TransportChecks`, `HtmlReport`). Burp-facing classes only do the network calls and UI. That is what makes the forging, oracle, limits, key-recovery and report logic unit-testable.

- **JWKS key selection refuses to guess.** It uses the key whose `kid` matches the token, or the only key if there's exactly one. If several keys exist and none match, it reports an error, because a wrong key gives a forged token that always fails, and that's harder to diagnose than an error message.

- **JWK injection embeds only the public key.** The attacker key pair is generated by the tool, and only its public half goes into the `jwk` header. A test asserts this, and verifies the forged signature against the embedded key, the same way a vulnerable server would.

- **Token substitution checks itself.** The forged token replaces the original wherever the replayed request carries it — header, cookie, body or URL. Verification refuses to run if the original token would still be sent, so the server can't accept the real token and credit the forged one.

### Testing

131 JUnit tests run on every push via GitHub Actions, plus an end-to-end test against the demo:

- **Forging** (`TokenForgerTest`, 14): known-answer tests for all five attacks, every forged signature checked against the key the server would use (including the empty key behind a `/dev/null` kid), and the broken-signature control token.
- **Oracle** (`VerdictClassifierTest`, 28; `PageWordsTest`, 6; `ObservationsTest`, 1): accepted, rejected and inconclusive cases, including public pages, same-size responses, a redirect baseline and a server error on the control — the false positives the security reviews found — a forged identity that opens a page the real token is refused, same-size logged-in and logged-out pages told apart by their words, pages whose words or size change by themselves, tokens shown in the page, and the order the five requests are sent in.
- **End to end** (`DemoOracleTest`, 6): every attack, forged by the real forger and judged by the real oracle, against the running [demo](demo/README.md): ACCEPTED on the vulnerable instances, never on the secure ones, and INCONCLUSIVE on the rotating public page in at least 47 of 50 checks. CI starts the demo in Docker and runs it on every push; locally it runs with `JWT_DEMO=1` and the demo up.
- **Detection** (`JWTDetectorTest`, 10) and **limits** (`ScanLimitsTest`, 3; `TokenStoreTest`, 6): a timing bound on hostile input, the per-text and size limits, store eviction with its secrets and baselines, and transport findings merged without duplicates.
- **Replay policy** (`BaselinePolicyTest`, 8; `ReplayPathTest`, 5): only 2xx HTML/JSON GETs, never state-changing paths (also percent-encoded), and a typed-in page must stay on the same site with nothing that could break the request line.
- **Request budget** (`RequestBudgetTest`, 6; `RequestGuardTest`, 3): all-or-nothing takes, separate hosts, no overspending under concurrent use, asking the first time.
- **JWKS** (`JwksKeysTest`, 7) and **sig2n** (`Sig2nSupportTest`, 7): kid matching, JWK → PEM round trips, partner-token choice and parsing real sig2n output.
- **Key-source headers** (`KeySourceHeaderCheckTest`, 6) and **cracking** (`SecretCrackerTest`, 3).
- **Transport checks** (`TransportChecksTest`, 6) and **report** (`HtmlReportTest`, 8; `ReportExporterTest`, 4): cookie flags, tokens never copied into evidence, script and img payloads in `kid`, claims and URLs escaped, tokens, query values and secrets hidden unless asked for, direction-override characters shown, and the file written owner-only.

Run them with `./gradlew test`. The [demo](demo/README.md) has 24 Python tests of its own, and CI also starts it in Docker and attacks it from outside.

---

## Demo: PortSwigger Web Security Academy labs

### Weak signing key: crack, tamper, solve

The tool was validated end-to-end against PortSwigger's [**JWT authentication bypass via weak signing key**](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-weak-signing-key) lab (Practitioner tier). The full chain from detection to admin-panel access ran through the extension UI:

![Crack-to-Repeater chain](docs/demo-crack-chain.gif)

1. Logged into the lab as `wiener:peter`. The session JWT was detected automatically and appeared in the JWT Inspector tab.

   ![PortSwigger lab token detected](docs/screenshots/06-portswigger-lab-token-detected.png)

2. Clicked **Crack secret**. The lab's signing key (`secret1`) was found in the bundled wordlist in roughly 30 ms.

3. Clicked **Forge attack → Modify claims**. The original payload was pre-filled. Edited `"sub":"wiener"` to `"sub":"administrator"`. Clicked **Generate**. The cracked secret was already in the signing field. Set **Page to replay** to `/admin` and clicked **Verify**: ACCEPTED, with the real token refused (HTTP 401) and the forged one let in (HTTP 200).

4. Clicked **Send to Repeater**. A new Repeater tab opened, named `JWT Inspector: Claim tampering`, with the forged token spliced into the session cookie.

5. In Repeater, changed the path from `/my-account` to `/admin`. **HTTP/2 200 OK** with the full admin panel HTML returned.

6. Changed path to `/admin/delete?username=carlos`. The lab marked the user as deleted and flipped to **Solved**.

Total time from clean lab to solved status: under one minute. Total clicks inside the extension UI: five.

### Also validated

Each of these was confirmed by the tool's own oracle, which reported **ACCEPTED**:

- **Algorithm confusion with no exposed key** (the demo at the top). The public key was recovered from two captured tokens with sig2n, the oracle picked the candidate the server accepted, and the re-signed HS256 token was accepted.
- **Algorithm confusion.** *Fetch key from server* pulled the public key from `/jwks.json`, the token was re-signed as HS256 with that key, and the server accepted it. No manual key handling.
- **JWK header injection.** The token was signed with a generated key pair, with the public key embedded in the `jwk` header, and the server accepted it.

## Try it locally: the vulnerable demo

[`demo/`](demo/README.md) is a small, deliberately vulnerable web shop to try every attack on, without an account anywhere. It runs as four instances on `127.0.0.1` only: two with every flaw switched on (HS256 and RS256) and two with every flaw off, where each attack must come back **REJECTED**.

```bash
cd demo
docker compose up --build -d --wait     # ports 8001-8004
```

Browse to `http://localhost:8001` through Burp and log in as `wiener / peter`. The [demo README](demo/README.md) lists which attack works where and what Verify should say on each page. CI runs the same attacks against it on every push.

---

## Security

The extension parses traffic from sites that may be hostile and can send requests to them, so it has been reviewed in two rounds (v1.1 and v1.4.0), each time twice and independently, against that threat model. The reviews and every finding — what was fixed, in which commit, and what is deliberately out of scope — are in [SECURITY.md](SECURITY.md), together with how to report a vulnerability.

## Limitations and future work

This is a deliberately bounded portfolio project. Known limits and roadmap items:

- **The verdict is a heuristic.** It compares status codes, sizes and, where the broken signature gets a normal page, the words on the pages, always with a negative control. Pages it can't tell apart get INCONCLUSIVE rather than a guess. Content that changes only now and then can look the same in both loads of the real page and still mislead it, so treat ACCEPTED as "very likely" and confirm it in Repeater.
- **HMAC only for cracking.** RSA and EC keys can't be recovered from a wordlist. RS256 tokens are covered by attacks that don't need the private key instead: algorithm confusion and JWK header injection.
- **sig2n needs Docker**, and its command contains two real tokens, which end up in your shell history. Use a test account.
- **No JKU or x5u injection forging.** These point the server at a key hosted somewhere else, so they need a server you control. Tokens that carry `jku`, `x5u`, `jwk` or `x5c` are flagged as findings, but the `jku`/`x5u` attacks aren't built.
- **Wordlist is fixed at startup.** A "Reload wordlist" button is on the roadmap; restart Burp to pick up a new bundled list. Browse-to-load works at any time.
- **Repeater integration is heuristic.** Unusual token placements (for example base64-wrapped tokens inside a custom envelope) need manual editing in Repeater.
- **Tokens in browser storage are out of reach.** A proxy only sees what crosses the network, so a token kept in `localStorage` or `sessionStorage` can't be checked for how it is stored, only for how it is sent.

## Tech stack

- **Java 21**, Gradle 9 (Kotlin DSL), Shadow plugin for fat JAR packaging
- **Montoya API** (Burp Suite extension SDK)
- **Nimbus JOSE+JWT** 10.11 for structural JWT validation and key handling
- **Standard `javax.crypto`** for MAC primitives
- **Swing** for the UI (Burp's native L&F)
- **JUnit** for the test suite
- **GitHub Actions** for CI on every push, with pinned actions and Dependabot, and for releases with build provenance attestations

## Author

Built by **Tauqeer Khan** as a portfolio piece for a Bachelor's in Cybersecurity. Reach out: [LinkedIn](https://www.linkedin.com/in/tauqeer-khan-462385243/).

## Licence

MIT. See `LICENSE`.
