"""Tests for the demo: every flaw works when it's on and fails when it's off.

    cd demo && python3 -m unittest -v
"""

import hashlib
import hmac
import http.client
import json
import os
import threading
import unittest

import jwt_core
import server
import tiny_rsa
from jwt_core import b64url_encode

INSTANCES = {}  # name -> (host, port), started once for all tests


def setUpModule():
    for name, alg, flaws in (("vuln-hs", "HS256", "all"), ("vuln-rs", "RS256", "all"),
                             ("secure-hs", "HS256", "none"), ("secure-rs", "RS256", "none")):
        httpd = server.build_server("127.0.0.1", 0, alg, server.parse_flaws(flaws), quiet=True)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        INSTANCES[name] = httpd


def tearDownModule():
    for httpd in INSTANCES.values():
        httpd.shutdown()
        httpd.server_close()


# HTTP helpers

def request(instance, path, token=None, method="GET", body=None, headers=None):
    host, port = INSTANCES[instance].server_address[:2]
    conn = http.client.HTTPConnection(host, port, timeout=10)
    headers = dict(headers or {})
    if token is not None:
        headers["Cookie"] = "session=" + token
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    result = response.status, response.headers, response.read().decode("utf-8")
    conn.close()
    return result


def login(instance, username="wiener", password="peter"):
    status, headers, _ = request(instance, "/login", method="POST",
                                 body=f"username={username}&password={password}",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    return status, headers.get("Set-Cookie", "")


def token_of(instance):
    _, cookie = login(instance)
    return cookie.split(";")[0].removeprefix("session=")


def logged_in(instance, token):
    """True if /my-account opens (200) for this token, False if it sends us to log in."""
    status, _, _ = request(instance, "/my-account", token)
    if status not in (200, 302):
        raise AssertionError(f"unexpected HTTP {status}")
    return status == 200


# Token helpers, written apart from jwt_core on purpose

def parts(token):
    header, payload, _ = token.split(".")
    return json.loads(jwt_core.b64url_decode(header)), json.loads(jwt_core.b64url_decode(payload))


def segment(obj):
    return b64url_encode(json.dumps(obj).encode())


def hs256(header, claims, key):
    signing_input = segment(header) + "." + segment(claims)
    mac = hmac.new(key, signing_input.encode(), hashlib.sha256).digest()
    return signing_input + "." + b64url_encode(mac)


def unsigned(header, claims):
    return segment({**header, "alg": "none"}) + "." + segment(claims) + "."


def broken_signature(token):
    head, _, sig = token.rpartition(".")
    mid = len(sig) // 2
    return head + "." + sig[:mid] + ("B" if sig[mid] == "A" else "A") + sig[mid + 1:]


class EveryInstance(unittest.TestCase):

    def test_real_token_logs_in_and_broken_signature_is_refused(self):
        # The extension's negative control depends on this, on every instance.
        for name in INSTANCES:
            with self.subTest(name):
                token = token_of(name)
                self.assertTrue(logged_in(name, token))
                self.assertFalse(logged_in(name, broken_signature(token)))

    def test_wrong_password_is_refused(self):
        for name in INSTANCES:
            with self.subTest(name):
                status, cookie = login(name, password="wrong")
                self.assertEqual(status, 200)
                self.assertEqual(cookie, "")

    def test_bearer_header_works_like_the_cookie(self):
        token = token_of("secure-hs")
        status, _, _ = request("secure-hs", "/my-account", headers={"Authorization": "Bearer " + token})
        self.assertEqual(status, 200)

    def test_admin_page_refuses_ordinary_users(self):
        for name in INSTANCES:
            with self.subTest(name):
                self.assertEqual(request(name, "/admin", token_of(name))[0], 401)
                self.assertEqual(request(name, "/admin")[0], 401)

    def test_garbage_tokens_are_guests_not_errors(self):
        for token in ("", "a.b", "a.b.c.d", "!!!.###.$$$", "x" * 9000):
            with self.subTest(token[:10]):
                self.assertEqual(request("vuln-hs", "/my-account", token)[0], 302)


class Flaws(unittest.TestCase):

    def test_alg_none(self):
        for name, accepted in (("vuln-hs", True), ("vuln-rs", True), ("secure-hs", False), ("secure-rs", False)):
            with self.subTest(name):
                header, claims = parts(token_of(name))
                self.assertEqual(logged_in(name, unsigned(header, claims)), accepted)

    def test_weak_secret(self):
        for name, accepted in (("vuln-hs", True), ("secure-hs", False)):
            with self.subTest(name):
                header, claims = parts(token_of(name))
                forged = hs256(header, {**claims, "sub": "administrator"}, b"your-256-bit-secret")
                self.assertEqual(request(name, "/admin", forged)[0], 200 if accepted else 401)

    @unittest.skipUnless(os.path.exists("/dev/null"), "needs /dev/null")
    def test_kid_path_traversal_to_an_empty_file(self):
        for name, accepted in (("vuln-hs", True), ("secure-hs", False)):
            with self.subTest(name):
                header, claims = parts(token_of(name))
                forged = hs256({**header, "kid": "../" * 12 + "dev/null"}, claims, b"")
                self.assertEqual(logged_in(name, forged), accepted)

    def test_kid_with_a_nul_byte_is_refused_not_a_crash(self):
        header, claims = parts(token_of("vuln-hs"))
        self.assertFalse(logged_in("vuln-hs", hs256({**header, "kid": "a\u0000b"}, claims, b"")))

    def test_alg_confusion_with_the_public_key(self):
        for name, accepted in (("vuln-rs", True), ("secure-rs", False)):
            with self.subTest(name):
                header, claims = parts(token_of(name))
                pem = INSTANCES[name].app.tokens.public_pem.encode()
                forged = hs256({**header, "alg": "HS256"}, claims, pem)
                self.assertEqual(logged_in(name, forged), accepted)

    def test_jwk_header_injection(self):
        attacker = tiny_rsa.generate()
        for name, accepted in (("vuln-hs", True), ("vuln-rs", True), ("secure-hs", False), ("secure-rs", False)):
            with self.subTest(name):
                header, claims = parts(token_of(name))
                header = {**header, "alg": "RS256", "kid": "attacker",
                          "jwk": jwt_core.jwk_from_public_key(attacker.public, "attacker")}
                signing_input = segment(header) + "." + segment(claims)
                forged = signing_input + "." + b64url_encode(tiny_rsa.sign(attacker, signing_input.encode()))
                self.assertEqual(logged_in(name, forged), accepted)

    def test_jwk_header_with_a_small_key_is_refused(self):
        attacker = tiny_rsa.generate(1024)  # outside the accepted 2048-4096 bits
        header, claims = parts(token_of("vuln-hs"))
        header = {**header, "alg": "RS256", "jwk": jwt_core.jwk_from_public_key(attacker.public, "x")}
        signing_input = segment(header) + "." + segment(claims)
        forged = signing_input + "." + b64url_encode(tiny_rsa.sign(attacker, signing_input.encode()))
        self.assertFalse(logged_in("vuln-hs", forged))

    def test_no_exp(self):
        self.assertNotIn("exp", parts(token_of("vuln-hs"))[1])
        header, claims = parts(token_of("secure-hs"))
        self.assertIn("exp", claims)

    def test_secure_server_refuses_a_token_without_exp(self):
        header, claims = parts(token_of("secure-hs"))
        del claims["exp"]
        secret = INSTANCES["secure-hs"].app.tokens.secret  # correctly signed, only exp is missing
        self.assertFalse(logged_in("secure-hs", hs256(header, claims, secret)))

    def test_secure_server_refuses_an_expired_token(self):
        tokens = INSTANCES["secure-hs"].app.tokens
        old = tokens.issue("wiener", now=1_000_000)
        self.assertFalse(logged_in("secure-hs", old))

    def test_cookie_flags(self):
        self.assertNotIn("HttpOnly", login("vuln-hs")[1])
        self.assertIn("HttpOnly; Secure; SameSite=Strict", login("secure-hs")[1])

    def test_token_in_url(self):
        token = token_of("vuln-hs")
        self.assertIn("/export?token=" + token, request("vuln-hs", "/", token)[2])
        self.assertEqual(request("vuln-hs", "/export?token=" + token)[0], 200)

        token = token_of("secure-hs")
        self.assertNotIn("/export?token=", request("secure-hs", "/", token)[2])
        self.assertEqual(request("secure-hs", "/export?token=" + token)[0], 401)


class Pages(unittest.TestCase):

    def test_username_from_a_forged_token_is_escaped(self):
        header, claims = parts(token_of("vuln-hs"))
        page = request("vuln-hs", "/", unsigned(header, {**claims, "sub": "<script>x</script>"}))[2]
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)

    def test_home_page_shows_who_is_logged_in(self):
        self.assertIn("Signed in as <strong>wiener</strong>", request("vuln-hs", "/", token_of("vuln-hs"))[2])
        self.assertIn("Welcome, guest", request("vuln-hs", "/")[2])

    def test_jwks_only_on_rs256(self):
        self.assertEqual(request("vuln-hs", "/.well-known/jwks.json")[0], 404)
        status, _, body = request("vuln-rs", "/.well-known/jwks.json")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["keys"][0]["kid"], jwt_core.KEY_ID)


class RsaAndStartup(unittest.TestCase):

    def test_sign_and_verify(self):
        key = INSTANCES["vuln-rs"].app.tokens.rsa_key
        signature = tiny_rsa.sign(key, b"message")
        self.assertTrue(tiny_rsa.verify(key.public, b"message", signature))
        self.assertFalse(tiny_rsa.verify(key.public, b"messagE", signature))
        self.assertFalse(tiny_rsa.verify(key.public, b"message", signature[1:]))

    def test_pem_holds_the_modulus(self):
        key = INSTANCES["vuln-rs"].app.tokens.rsa_key.public
        pem = tiny_rsa.public_pem(key)
        self.assertTrue(pem.startswith("-----BEGIN PUBLIC KEY-----\n"))
        self.assertTrue(pem.endswith("\n-----END PUBLIC KEY-----\n"))
        self.assertTrue(all(len(line) <= 64 for line in pem.splitlines()))

    def test_refuses_to_listen_on_a_network_address(self):
        with self.assertRaises(SystemExit):
            server.main(["--host", "0.0.0.0", "--port", "0"])

    def test_unknown_flaw_is_an_error(self):
        with self.assertRaises(Exception):
            server.parse_flaws("weak_secret,bogus")


if __name__ == "__main__":
    unittest.main()
