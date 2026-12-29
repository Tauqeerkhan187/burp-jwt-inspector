"""JWT issuing and checking for the demo, with each flaw behind a switch.

Every flaw is one branch in TokenService, marked "FLAW", next to what a careful
server does instead. With no flaws switched on, the checks are strict: the
server picks the algorithm and the key, never the token.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path

import tiny_rsa

# Flaws in the tokens themselves. The server adds two more about how tokens travel.
TOKEN_FLAWS = ("weak_secret", "alg_none", "kid_path", "alg_confusion", "jwk_header", "no_exp")

# The example secret from the jwt.io debugger. It is in the extension's wordlist.
WEAK_SECRET = b"your-256-bit-secret"
KEY_ID = "demo-key-1"
ISSUER = "jwt-demo"
LIFETIME_SECONDS = 3600

MAX_TOKEN_LENGTH = 8192
MAX_KEY_FILE_BYTES = 4096
RSA_BITS_FROM_TOKENS = (2048, 4096)  # key sizes accepted from a token's jwk header

BASE64URL = re.compile(r"[A-Za-z0-9_-]*")


class InvalidToken(Exception):
    """The token is malformed, unsigned, badly signed or expired."""


class TokenService:
    def __init__(self, alg: str, flaws, keys_dir: Path):
        if alg not in ("HS256", "RS256"):
            raise ValueError("alg must be HS256 or RS256")
        self.alg = alg
        self.flaws = frozenset(flaws)
        self.keys_dir = keys_dir
        self.secret = None
        self.rsa_key = None
        if alg == "HS256":
            # FLAW weak_secret: a secret from a tutorial, found by any wordlist.
            # Fix: 32 random bytes, kept out of the code.
            self.secret = WEAK_SECRET if "weak_secret" in self.flaws else secrets.token_bytes(32)
        else:
            self.rsa_key = tiny_rsa.generate()
            self.public_pem = tiny_rsa.public_pem(self.rsa_key.public)

    def issue(self, subject: str, now: float = None) -> str:
        now = int(time.time() if now is None else now)
        header = {"alg": self.alg, "typ": "JWT", "kid": KEY_ID}
        claims = {"iss": ISSUER, "sub": subject, "iat": now}
        if "no_exp" not in self.flaws:
            claims["exp"] = now + LIFETIME_SECONDS
        signing_input = _segment(header) + "." + _segment(claims)
        if self.alg == "HS256":
            signature = _hs256(self.secret, signing_input.encode("ascii"))
        else:
            signature = tiny_rsa.sign(self.rsa_key, signing_input.encode("ascii"))
        return signing_input + "." + b64url_encode(signature)

    def verify(self, token: str, now: float = None) -> dict:
        """The token's claims if it is valid, otherwise raises InvalidToken."""
        header, claims, signing_input, signature = _split(token)
        alg = header.get("alg")
        if not isinstance(alg, str):
            raise InvalidToken("no algorithm")

        if alg.lower() == "none":
            # FLAW alg_none: an unsigned token is accepted.
            # Fix: never accept "none".
            if "alg_none" in self.flaws and signature == b"":
                return self._checked(claims, now)
            raise InvalidToken("unsigned token")

        if "jwk" in header and "jwk_header" in self.flaws:
            # FLAW jwk_header: checks the signature with the key the token brings
            # along, so anyone can sign. Fix: ignore jwk (and jku, x5u) in tokens;
            # use only keys the server already has.
            key = public_key_from_jwk(header["jwk"])
            if alg != "RS256" or not tiny_rsa.verify(key, signing_input, signature):
                raise InvalidToken("bad signature")
            return self._checked(claims, now)

        if alg != self.alg:
            # FLAW alg_confusion: an RS256 server lets the token switch to HS256
            # and then uses its public key, which anyone can download, as the
            # HMAC secret. Fix: the server decides the algorithm, not the token.
            if self.alg == "RS256" and alg == "HS256" and "alg_confusion" in self.flaws:
                if hmac.compare_digest(_hs256(self.public_pem.encode("ascii"), signing_input), signature):
                    return self._checked(claims, now)
                raise InvalidToken("bad signature")
            raise InvalidToken("unexpected algorithm")

        if alg == "HS256":
            valid = hmac.compare_digest(_hs256(self._hmac_key(header), signing_input), signature)
        else:
            valid = tiny_rsa.verify(self.rsa_key.public, signing_input, signature)
        if not valid:
            raise InvalidToken("bad signature")
        return self._checked(claims, now)

    def jwks(self):
        """The public key set, or None on an HS256 server (it has no public key)."""
        if self.rsa_key is None:
            return None
        return {"keys": [jwk_from_public_key(self.rsa_key.public, KEY_ID)]}

    def _hmac_key(self, header: dict) -> bytes:
        kid = header.get("kid", KEY_ID)
        if kid == KEY_ID:
            return self.secret
        if "kid_path" in self.flaws and isinstance(kid, str):
            # FLAW kid_path: kid is added to a folder path unchecked, so
            # "../../../dev/null" makes the key an empty file.
            # Fix: look kid up in a fixed table of known keys.
            return _read_key_file(self.keys_dir / kid)
        raise InvalidToken("unknown key id")

    def _checked(self, claims: dict, now: float) -> dict:
        if not isinstance(claims.get("sub"), str):
            raise InvalidToken("no subject")
        exp = claims.get("exp")
        if exp is None:
            # FLAW no_exp: a token without exp is accepted (and issued), so a
            # stolen token works forever. Fix: require exp and keep it short.
            if "no_exp" in self.flaws:
                return claims
            raise InvalidToken("no expiry")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            raise InvalidToken("bad expiry")
        if exp <= (time.time() if now is None else now):
            raise InvalidToken("expired")
        return claims


# JWK conversion

def jwk_from_public_key(key: tiny_rsa.PublicKey, kid: str) -> dict:
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
            "n": b64url_encode(_int_bytes(key.n)), "e": b64url_encode(_int_bytes(key.e))}


def public_key_from_jwk(jwk) -> tiny_rsa.PublicKey:
    """Reads an RSA key from a token header, with limits so a huge key can't stall the server."""
    if not isinstance(jwk, dict) or jwk.get("kty") != "RSA":
        raise InvalidToken("jwk is not an RSA key")
    n = int.from_bytes(_b64url_field(jwk, "n"), "big")
    e = int.from_bytes(_b64url_field(jwk, "e"), "big")
    low, high = RSA_BITS_FROM_TOKENS
    if not low <= n.bit_length() <= high or e < 3 or e % 2 == 0 or e.bit_length() > 32:
        raise InvalidToken("jwk key size not accepted")
    return tiny_rsa.PublicKey(n, e)


# Encoding helpers

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not BASE64URL.fullmatch(text) or len(text) % 4 == 1:
        raise InvalidToken("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _segment(obj: dict) -> str:
    return b64url_encode(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def _split(token: str):
    if not isinstance(token, str) or len(token) > MAX_TOKEN_LENGTH:
        raise InvalidToken("missing or too long")
    parts = token.split(".")
    if len(parts) != 3:
        raise InvalidToken("not three parts")
    header = _json_object(parts[0])
    claims = _json_object(parts[1])
    signature = b64url_decode(parts[2])
    return header, claims, (parts[0] + "." + parts[1]).encode("ascii"), signature


def _json_object(segment: str) -> dict:
    try:
        value = json.loads(b64url_decode(segment))
    except (ValueError, UnicodeDecodeError) as e:
        raise InvalidToken("not JSON") from e
    if not isinstance(value, dict):
        raise InvalidToken("not a JSON object")
    return value


def _b64url_field(jwk: dict, name: str) -> bytes:
    value = jwk.get(name)
    if not isinstance(value, str):
        raise InvalidToken("jwk has no " + name)
    return b64url_decode(value)


def _hs256(key: bytes, data) -> bytes:
    if isinstance(data, str):
        data = data.encode("ascii")
    return hmac.new(key, data, hashlib.sha256).digest()


def _int_bytes(value: int) -> bytes:
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def _read_key_file(path: Path) -> bytes:
    # O_NONBLOCK so a pipe or a terminal can't make the request hang, and a
    # size cap so a huge file or /dev/zero can't use up memory.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            return os.read(fd, MAX_KEY_FILE_BYTES)
        finally:
            os.close(fd)
    except (OSError, ValueError) as e:  # ValueError: a NUL byte in the path
        raise InvalidToken("key file not readable") from e
