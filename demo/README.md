# JWT demo shop (deliberately vulnerable)

> **Warning:** this server is vulnerable on purpose. Run it on your own machine
> only. It listens on `127.0.0.1` and refuses any other address unless you pass
> `--allow-non-loopback`, which only the Docker image does (Docker then
> publishes the port on `127.0.0.1` only). Never deploy it.

A small web shop that logs users in with JWTs, built as the test target for
burp-jwt-inspector. Every attack the extension can forge works against one of
its flaws, and every flaw can be switched off. With all flaws off, every attack
must fail: that is how you check the extension says **REJECTED** on a secure
server and doesn't just find something everywhere.

Python standard library only, no dependencies. RS256 is written out by hand
in `tiny_rsa.py` so each flaw sits visibly in the code instead of inside a
library. Every flaw is one branch in `jwt_core.py`, marked `FLAW`, next to
what a careful server does instead.

## Start it

With Docker (four instances, ports 8001 to 8004):

```bash
cd demo
docker compose up --build -d --wait
python3 smoke_test.py          # optional: checks all four from outside
docker compose down            # when you're done
```

Without Docker (Python 3.9+), one instance per terminal:

```bash
cd demo
python3 server.py --alg HS256 --flaws all --port 8001
```

Log in as **wiener / peter**. `administrator` exists too, but nobody knows its
password: the only way in is a forged token.

## Instances

| Port | Name | Signs with | Flaws |
|---|---|---|---|
| 8001 | vuln-hs | HS256 | all |
| 8002 | vuln-rs | RS256, key published at `/.well-known/jwks.json` | all |
| 8003 | secure-hs | HS256, 32 random bytes | none |
| 8004 | secure-rs | RS256 | none |

`--flaws` takes `all`, `none`, or a list such as `alg_none,kid_path` to try one
flaw at a time.

## Flaws and the attack for each

| Flaw (`--flaws` name) | Where | Attack in the extension | Try on |
|---|---|---|---|
| `weak_secret`: the jwt.io example secret `your-256-bit-secret` | HS256 | Crack, then Modify claims | 8001 |
| `alg_none`: unsigned tokens accepted | both | alg:none | 8001, 8002 |
| `kid_path`: `kid` added to a folder path unchecked | HS256 | kid injection, `../../../../../../../dev/null` with an empty secret | 8001 |
| `alg_confusion`: an HS256 token is checked with the public key as the HMAC secret | RS256 | Fetch the key from the JWKS, then Algorithm confusion | 8002 |
| `jwk_header`: the key in the token's own `jwk` header is trusted | both | JWK injection | 8001, 8002 |
| `no_exp`: tokens have no `exp` and none is required | both | (finding: missing expiry) | 8001, 8002 |
| `cookie_flags`: no `HttpOnly`, `Secure` or `SameSite` | both | (finding on the `Set-Cookie`) | 8001, 8002 |
| `token_in_url`: the export link carries the token in the URL | both | (finding: token in the URL) | 8001, 8002 |

On 8003 and 8004 the same attacks must all fail, and the cracker must not find
the secret.

## Pages, and what Verify should say

Each page tests one path of the extension's verification oracle.

| Page | Real token | No or broken token | Forged token, if the server accepts it | Expected verdict |
|---|---|---|---|---|
| `/` | "Signed in as wiener" | "Welcome, guest" | signed-in page | ACCEPTED by content (vulnerable), REJECTED (secure) |
| `/my-account` | 200 | 302 to `/login` | 200 | ACCEPTED (vulnerable), REJECTED (secure) |
| `/admin` | 401 (wiener isn't admin) | 401 | 200 with `sub` set to `administrator` | ACCEPTED (vulnerable), INCONCLUSIVE (secure: a page the real token can't open can't prove a rejection) |
| `/tips` | public, random tip | the same | the same | INCONCLUSIVE: the page doesn't check the token |

`/tips` changes on every load and looks the same to everyone. It is the
regression check for pages that change by themselves: 1.4.1 got it wrong in
about a third of checks, 1.5.0 in under 1 in 100 (all five loads can line up by
chance; no oracle can tell that apart from a real logged-in page).

The admin panel only lists users. No page changes anything, so it is safe for
the extension to replay any of them.

## Tests

```bash
cd demo
python3 -m unittest -v     # every flaw on and off, 24 tests, about 4 seconds
```

CI runs these, then builds the image, starts all four instances, runs
`smoke_test.py` against them, and then the extension's own end-to-end test
(`DemoOracleTest`): every attack, forged and judged by the extension's code. To
run that one locally, with the demo up:

```bash
JWT_DEMO=1 ./gradlew test --tests '*DemoOracleTest'
```

## Safety rails

- Loopback only, as above. In Docker the container runs as an unprivileged
  user with a read-only file system, no capabilities, `no-new-privileges`, and
  memory and process limits.
- `kid_path` reads at most 4 KB, never blocks on a pipe, and never shows what
  it read. In Docker it can only reach the container's own files.
- Keys taken from a token's `jwk` header must be 2048 to 4096 bits, so a huge
  key can't stall the server.
- Everything shown from a token (the username) is HTML-escaped: cross-site
  scripting isn't one of the lessons.
- `tiny_rsa.py` is for the demo only: it isn't constant-time. Don't copy it.
