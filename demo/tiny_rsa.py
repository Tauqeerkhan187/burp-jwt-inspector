"""RSA for the demo: key generation, RS256 signatures and the public key as PEM.

Written by hand so the demo needs nothing beyond Python's standard library.
DEMO ONLY: it is not constant-time and has no blinding. Never use it for real keys.
"""

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass

E = 65537

# DER prefix that says "this is a SHA-256 hash" (RFC 8017, section 9.2, note 1).
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")

# DER for SEQUENCE { OID rsaEncryption, NULL }, the algorithm part of a public key.
RSA_ALGORITHM = bytes.fromhex("300d06092a864886f70d0101010500")

SMALL_PRIMES = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73)


@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    @property
    def size_in_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


@dataclass(frozen=True)
class PrivateKey:
    n: int
    e: int
    d: int

    @property
    def public(self) -> PublicKey:
        return PublicKey(self.n, self.e)


def generate(bits: int = 2048) -> PrivateKey:
    """A new key pair. Takes a second or two in pure Python."""
    while True:
        p = _random_prime(bits // 2)
        q = _random_prime(bits // 2)
        if p != q:
            n = p * q
            return PrivateKey(n, E, pow(E, -1, (p - 1) * (q - 1)))


def sign(key: PrivateKey, message: bytes) -> bytes:
    """RS256 signature: RSASSA-PKCS1-v1_5 with SHA-256."""
    k = key.public.size_in_bytes
    m = int.from_bytes(_encoded_hash(message, k), "big")
    return pow(m, key.d, key.n).to_bytes(k, "big")


def verify(key: PublicKey, message: bytes, signature: bytes) -> bool:
    """True if the signature is valid. Rebuilds the whole expected block and
    compares it, instead of parsing the padding: parsing is where RSA
    signature checks usually go wrong."""
    k = key.size_in_bytes
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= key.n:
        return False
    recovered = pow(s, key.e, key.n).to_bytes(k, "big")
    return hmac.compare_digest(recovered, _encoded_hash(message, k))


def public_pem(key: PublicKey) -> str:
    """X.509 SubjectPublicKeyInfo PEM with 64-character lines and a trailing
    newline: the exact bytes the extension uses as the HMAC key in an
    algorithm confusion attack."""
    rsa_public_key = _der(0x30, _der_int(key.n) + _der_int(key.e))
    der = _der(0x30, RSA_ALGORITHM + _der(0x03, b"\x00" + rsa_public_key))
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


# Helpers

def _encoded_hash(message: bytes, k: int) -> bytes:
    """EMSA-PKCS1-v1_5: 00 01 FF..FF 00 || DigestInfo || SHA-256(message)."""
    t = SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def _random_prime(bits: int) -> int:
    while True:
        # Top two bits set so p * q has exactly 2 * bits bits; lowest bit set so it's odd.
        candidate = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        # p % E == 1 would make p - 1 divisible by E, and then d doesn't exist.
        if candidate % E != 1 and _is_probable_prime(candidate):
            return candidate


def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin test. A composite passes with probability below 4^-40."""
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + length + content


def _der_int(value: int) -> bytes:
    # bit_length // 8 + 1 bytes is the shortest form that keeps the sign bit 0:
    # it adds a 00 byte exactly when the top bit of the number is set.
    return _der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))
