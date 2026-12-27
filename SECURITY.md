# Security

JWT Inspector is a Burp Suite extension that parses traffic from the sites you test
and can send requests to them. That makes its own security part of the job: a
hostile target must not be able to stall Burp, exhaust its memory, or trick the
extension into sending requests you didn't intend. This document describes how
the extension is built to resist that, what has been reviewed, and what is
deliberately left out of scope.

## Reporting a vulnerability

Please report security issues privately through GitHub: **Security → Report a
vulnerability** on this repository. Don't open a public issue for a vulnerability.
Include the version, what you did, what happened and, if possible, a minimal
reproduction. You'll get a reply within a week.

## Supported versions

| Version | Supported |
|---|---|
| 1.4.x | ✅ |
| 1.2.x – 1.3.x | ❌ Update to 1.4 |
| < 1.2 | ❌ Contains the issues listed under "Independent reviews" |

## Threat model

| Actor / risk | Why it matters |
|---|---|
| **The hostile target site** (main threat) | Pentesters test hostile sites by definition. The site controls every response the extension parses and every token it sees. |
| **Your own machine and secrets** | Real tokens, cracked secrets, clipboard, shell history, logs. |
| **Unintended requests to the target** | The verification oracle and key recovery replay requests; they must never repeat an action that changes state. |
| **Build and release chain** | Gradle, GitHub Actions and dependencies decide what ends up in the jar. |

## Security controls

**Passive scanning (runs on Burp's proxy threads, so it must never be slow)**
- JWT detection runs in linear time: 1 MB of hostile input scans in ~40 ms. A
  regression test fails if it ever becomes slow again.
- Bodies over 2 MB and binary types (images, fonts, media, archives, PDFs) are not
  scanned; at most 20 distinct tokens per header or body; tokens over 16 KB skipped.
- At most 1000 tokens are kept. The least recently seen is evicted together with
  its findings, cracked secret and replay baseline. UI updates are batched.
- The proxy handler never sends requests.

**Active requests (only on a user action: Verify, key recovery, JWKS fetch)**
- Before the first requests to a host, a dialog names the host and says they carry
  the real token; "Don't ask again" lasts until the token list is cleared. The JWKS
  fetch carries no token and isn't asked about.
- Each host gets at most 60 requests from the extension until Clear, counted for
  Verify, key recovery and the JWKS fetch alike, so a mistyped target or a stuck
  loop can't flood a site.
- Only GET requests that returned a 2xx HTML or JSON page with the real token are
  replayed. Never POST/PUT/DELETE, never the login or logout that issued a token,
  and never paths that suggest a state change (logout, delete, reset, revoke,
  confirm, unsubscribe...).
- You can choose the page to replay (e.g. `/admin` after changing `sub`). Only the
  path changes: method, host and headers stay those of a request that accepted the
  real token. The path must start with a single `/`, may not contain spaces or
  control characters (no request-line or header injection), and gets the same deny
  list as recorded pages.
- The target is shown before sending ("Verify will replay GET https://...") and in
  every verdict.
- Each verification sends three requests: the real token, the real token with a
  broken signature (negative control), and the forged token. ACCEPTED requires the
  forged token to behave like the real one *and* the broken signature to be
  refused (401/403, a redirect or a different page). Errors such as 5xx or 429
  give INCONCLUSIVE, never ACCEPTED. On a page the real token is refused, the
  forged token counts as ACCEPTED only if it gets in while the broken signature is
  refused too.
- When the broken signature gets a normal page, the pages are also compared by their
  words (bounded: 512 KB and 5000 words per page). REJECTED then requires the forged
  page to be the logged-out one; anything in between is INCONCLUSIVE.
- Verification refuses to run if the replayed request doesn't carry the real
  token, or if the real token would still be sent alongside the forged one.
- `jku` and `x5u` headers are reported, never fetched. JWKS is only fetched from
  fixed `/.well-known` paths on the captured host, and only when you click Fetch.

**Your data**
- Nothing is written to disk or to Burp's project file by the extension, except a
  report you export yourself; tokens and cracked secrets live in memory only. Logs
  contain no tokens or secrets.
- Exported reports shorten tokens and hide cracked secrets unless you tick
  *Include full tokens and secrets*. Every value from the traffic is HTML-escaped,
  and the page's Content-Security-Policy (`default-src 'none'`) allows no scripts
  or outside requests, so a hostile token can't attack whoever opens the report.
- Tokens only ever contain base64url characters and dots, so the generated sig2n
  command can't carry shell metacharacters from a hostile token.

**Build and release**
- Gradle distribution pinned by SHA-256 (`distributionSha256Sum`); official
  wrapper jar.
- GitHub Actions pinned to commit SHAs; the workflow token is read-only.
- Dependabot updates actions and dependencies weekly; updates are merged only
  after CI passes. `main` is protected against deletion and force pushes.
- Releases are built by GitHub Actions from the tagged commit, after all tests pass,
  never on a developer's machine. Each has a `.sha256` file and a signed build
  provenance attestation; check a download with
  `gh attestation verify jwt-inspector-1.4.0.jar -R Tauqeerkhan187/burp-jwt-inspector`.
  Only the release workflow can write; CI is read-only.

## Independent reviews

In December 2026 the code (commit `f1b89d7`) was reviewed twice, independently
and blind to each other: once with Claude and once with ChatGPT, against the
threat model above. Both reviews measured the most serious issue, and every
finding was either fixed or is documented below.

| Finding | Severity | Status |
|---|---|---|
| Quadratic-time JWT scan: a crafted 128 KB response stalled the proxy for 18 s | High | Fixed (`0fb84c4`) |
| No limits on scanned bodies, tokens per message or stored tokens | High | Fixed (`095562c`) |
| An error on the broken-signature control (e.g. 503) could yield ACCEPTED | Medium | Fixed (`891597f`) |
| A state-changing GET could be replayed by Verify | Medium | Mitigated (`92d13c7`): risky paths skipped, target shown first |
| Replay may go to another host that received the same token | Low | Mitigated (`92d13c7`): full URL shown. See limitations. |
| Live tokens in the generated sig2n command | Low | Documented; warning in the dialog (`1eeda49`) |
| Closing the crack dialog didn't stop cracking | Low | Fixed (`1eeda49`) |
| Full local wordlist path in logs | Low | Fixed (`1eeda49`) |
| Gradle 8.10 affected by daemon deserialization advisories; stale wrapper jar | Low | Fixed: Gradle 9.9.4, checksum pinned (`f2b9fb5`, `ff3ee82`) |
| Mutable action tags; default workflow permissions | Low | Fixed (`f2b9fb5`) |
| Release jars without verifiable provenance | Low | Fixed (`5e3ced1`): built and attested by GitHub Actions |
| Cracked secrets shown unmasked | Low | Accepted: your own tool, on your own screen |

An earlier external review (November 2026) led to the negative control, GET-only
replay and the substitution checks.

## Known limitations

- **The verdict is a heuristic.** It compares status codes, sizes and, where the
  broken signature gets a normal page, the words on the pages, with a negative
  control. Pages it can't tell apart get INCONCLUSIVE, but treat ACCEPTED as "very
  likely" and confirm it in Repeater.
- **Replay targets aren't tied to one host.** The same token may be replayed
  against another host that already received it from your browser. This is
  deliberate, because single sign-on uses one token across hosts; the full URL is
  shown before and after every check.
- **The sig2n command contains two real tokens.** The sig2n tool only accepts
  tokens as arguments, so they end up in your shell history. Use a test account.
- **Out of scope:** Burp itself, including its proxy history and project files,
  which store all traffic you send through it.

## Using it safely

Only test systems you're authorised to test. Prefer test accounts: Verify sends
three requests per click, and key recovery three per candidate key, all carrying
real credentials. The extension asks before the first of them and stops at 60 per
host.
