# Changelog

## 1.5.0

### Added
- **A deliberately vulnerable demo** (`demo/`): a small web shop to try every attack on, run with Docker on `127.0.0.1` only. Two instances have every flaw on, two have every flaw off and must make every attack fail. Standard library only, 24 tests, and CI attacks the running containers on every push.
- **An end-to-end test of the oracle** (`DemoOracleTest`): every attack, forged by the real forger and judged by the real oracle, against the running demo in CI.

### Fixed
Found by testing against the demo:
- **kid injection with an empty secret works.** Java refuses an empty HMAC key, so the `/dev/null` attack, which needs exactly that, failed with "Empty key". One zero byte gives the same signature (HMAC pads short keys with zeros).
- **The default kid payload goes deeper:** `../../../../../../../dev/null` reaches `/dev/null` from seven folders down; `../../../dev/null` only worked from three.

- **Rotating content no longer decides the verdict.** 1.4.1 loaded only the real page twice, and content those two loads didn't show made the broken signature look logged out: on the demo's rotating `/tips` page, 1 check in 3 said ACCEPTED or REJECTED instead of INCONCLUSIVE (the 1.4.1 entry below claimed too much). Verify now loads the broken signature's page twice too, and if either page's words change by themselves it judges by status and size only. Now under 1 in 100.
- **A page that shows the token no longer confuses the content check.** The token's random pieces counted as words, so a page with the token in a link looked different for every token. JWTs in a page are now skipped.

### Changed
- **Verify sends 5 requests** instead of 4, so the 60-request budget covers 12 checks per host.

## 1.4.1

Fixes from a security review of 1.4.0, done twice and independently (Claude and ChatGPT). Details in SECURITY.md.

### Security
- **Release builds can't touch the release.** The build (Gradle plugins, dependencies, tests) runs in a read-only job without saved credentials or cache; a separate job with write access and the signing token only checks, attests and publishes the jar.
- **No false ACCEPTED from rotating content.** Verify loads the real page twice and ignores words that changed between the loads; request IDs and UUID pieces are ignored too. Verify now sends 4 requests.
- **The deny list reads encoded paths.** `/admin/%64elete` (and double encoding) is refused like `/admin/delete`.
- **Masked reports hide query values** (`?api_key=…`), and reports are written readable only by you (`rw-------`), via a temporary file.
- Direction-override and invisible characters in claims are shown as `[U+202E]` in reports.

### Fixed
- Closing key recovery stops the search.
- `lab.test.` and `lab.test` share one request budget.
- Verify no longer copies whole response bodies before reading the first 512 KB.

## 1.4.0

Judges pages by what they say, asks before it sends, and is built and signed by GitHub.

### New
- **Content-based verdict.** When the broken signature gets a normal page (the logged-out version), Verify compares words: what only the real token's page shows (the username, "Log out") must be on the forged page. Pages that differ by a few bytes now get a clear ACCEPTED or REJECTED, naming the words that decided. Numbers and random values (CSRF tokens, IDs) are ignored; at most 512 KB and 5000 words per page.
- **Confirmation and request budget.** Before the first requests to a host, a dialog names the host and shows the budget; at most 60 requests per host until Clear. Covers Verify, key recovery (asked once, counted per candidate) and the JWKS fetch.
- **Releases built and signed by GitHub.** Pushing a tag builds the jar on GitHub Actions from that commit, with a `.sha256` file and a build provenance attestation: `gh attestation verify jwt-inspector-1.4.0.jar -R Tauqeerkhan187/burp-jwt-inspector`.

### Fixed
- INCONCLUSIVE explanations were swapped: a refused broken signature was described as "an error rather than a refusal".
- Forging a token identical to the real one (same claims, real key) is now explained instead of refused as "real token would still be sent".

## 1.3.0

Checks how tokens travel, exports an HTML report, and lets Verify test a token forged for another user.

### New
- **Choose the page to replay.** A *Page to replay* field in the forge dialog, pre-filled with the recorded page. Verify and Send to Repeater use it, and Reset restores it. Only the path changes; other sites, spaces, control characters and state-changing paths are refused.
- **Transport checks.** Token cookies set without `HttpOnly` or `Secure` (MEDIUM) or without a `SameSite` restriction (LOW), and tokens sent in a URL (MEDIUM). The evidence shows the cookie's name and attributes, never the token.
- **HTML report export.** *Export report…* saves a self-contained report of every token with findings, grouped by host, most severe first. Tokens are shortened and cracked secrets hidden by default; a tick box includes them, with a warning at the top of the report. Every value from the traffic is HTML-escaped and a strict Content-Security-Policy blocks scripts.

### Changed
- **Oracle:** when the real token and the broken signature are both refused but the forged token gets in, the verdict is ACCEPTED: the server accepted the forged identity. Before, any page the real token was refused gave INCONCLUSIVE.

### Fixed
- A token forged with `sub=administrator` was REJECTED on `/my-account?id=wiener`, a page only the original user can open, although the server accepted it. Verify it on `/admin` instead.
- Finding cards stretched to fill the panel, leaving large gaps.
- Missing spaces in the HMAC and unknown-algorithm finding texts.

## 1.2.0

Hardened after two independent security reviews, a much stricter verification oracle, and RSA public-key recovery for servers that expose no JWKS.

### New
- **Recover the public key with sig2n.** On the algorithm-confusion tab, when the server publishes no JWKS: the tool builds the `portswigger/sig2n` command from two captured tokens signed by the same key, parses the tool's output, and tests every candidate key against the server. The first one the server accepts fills in the key field. Verified against PortSwigger's "algorithm confusion with no exposed key" lab.
- **Key-source header check.** `jku`, `x5u`, `jwk` and `x5c` headers, which tell the server where to get its verification key, are flagged as MEDIUM findings with remediation advice.
- **SECURITY.md**: threat model, security controls, the results of both reviews with the fixing commits, and how to report a vulnerability.

### Verification oracle
- **Negative control.** Each check sends three requests: the real token, the real token with its signature broken, and the forged token. ACCEPTED now requires the forged token to behave like the real one *and* the broken signature to be refused (401/403, a redirect or a different page). Public pages, same-size responses and server errors give INCONCLUSIVE instead of a false ACCEPTED.
- **Replays the right page.** The oracle replays the latest GET that returned a 2xx HTML or JSON page with the token, not wherever the token was first seen (often `/login` or `/logout`). It never replays POST requests or paths that suggest a state change (logout, delete, reset, confirm...).
- **Shows where it sends requests.** Generate previews the request Verify will replay, and every verdict names the full URL. Verdicts are shown in full on two lines instead of being cut off.
- **Refuses meaningless checks**: if the replayed request doesn't carry the real token, or the real token would still be sent along with the forged one.

### Security fixes
Found by the reviews; details in [SECURITY.md](SECURITY.md).
- **JWT detection runs in linear time.** A crafted 128 KB response used to stall Burp's proxy for 18 seconds; 1 MB now scans in about 40 ms.
- **Bounded scanning and storage.** Bodies over 2 MB and binary content aren't scanned; at most 20 tokens per header or body; at most 1000 stored tokens, evicting the least recently seen with its findings, secret and baseline.
- Closing the crack dialog stops the crack; logs show the wordlist's file name, not its full path; the sig2n dialog warns that its command contains live tokens; sig2n only pairs tokens from the same host and issuer.

### Build and supply chain
- Gradle 9.9.4 with its download pinned by SHA-256; Shadow 9.6.1; Nimbus JOSE+JWT 10.11.1; Montoya API 2026.7; JUnit 6.
- CI actions pinned to commit SHAs with a read-only token; Dependabot keeps them and the dependencies up to date; `main` is protected.

### Fixed
- The token list read "2tokens".

### Quality
- 72 unit tests (up from 36), including timing tests against hostile input and regression tests for every finding the reviews confirmed.

### Install
Download `jwt-inspector-1.2.0.jar` from the release and check its SHA-256 against the one in the release notes. In Burp, remove the old version, then **Extensions → Installed → Add → Java** and select the JAR.

## 1.1.0

### New
- **Key-source header check.** Flags `jku`, `x5u`, `jwk` and `x5c` headers, which tell the server where to get its verification key, as MEDIUM findings with remediation advice.

### Quality
- 42 unit tests (up from 36).

## 1.1.0

Two new attacks against RS256 tokens, and a forge dialog that's easier to use.

### New
- **Algorithm confusion: JWKS auto-fetch.** One click downloads the server's JWKS (`/.well-known/jwks.json`, then `/jwks.json`) through Burp, picks the key matching the token's `kid`, and fills in its PEM. If several keys exist and none match, it reports that instead of guessing.
- **JWK header injection.** Signs the token with a freshly generated RSA key pair and embeds its public half in the `jwk` header.

Both were verified ACCEPTED by the built-in oracle against PortSwigger's algorithm-confusion and jwk-header-injection labs.

### Changed
- The startup output in Burp's Output tab now lists the loaded checks, attacks and wordlist size, read from the code instead of a hand-written line.

### Fixed
- The forged-token box collapsed on tabs with many inputs. Tab content now scrolls instead.
- Long status messages overlapped the Generate button. The status line now has its own row, with the full text on hover.

### Quality
- 36 unit tests (up from 25), including JWK → PEM round trips and verifying JWK-injection signatures against the embedded key.

### Install
Download `jwt-inspector-1.1.0.jar` from the release. In Burp, remove the 1.0.0 extension, then **Extensions → Installed → Add → Java** and select the JAR.

## 1.0.0

First stable release of JWT Inspector, a Burp Suite extension that automates the JWT attack chain: detect, analyse, crack, forge, verify.

### Features
- **Passive detection** of JWTs in proxied requests and responses (headers, cookies, params, bodies)
- **Six vulnerability checks** with severity-ranked findings
- **HMAC secret cracking** at ~1M attempts/sec against a bundled 103k-entry wordlist, or your own
- **Forging**: alg:none, kid injection, claim tampering, and RS256→HS256 algorithm confusion
- **Verification oracle**: replays the forged token next to the real one and reports ACCEPTED / REJECTED / INCONCLUSIVE, instead of assuming HTTP 200 means success
- **Send to Repeater** with the forged token substituted into the original request

### Quality
- 25 unit tests covering forging, cracking, detection and the oracle's decision logic
- CI builds and tests every push

### Install
1. Download `jwt-inspector-1.0.0.jar` from the release.
2. In Burp: **Extensions → Installed → Add → Java**, then select the JAR.

Requires Burp Suite 2024.x or later (Montoya API). For authorised testing only.
