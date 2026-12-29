"""Checks the four running instances from outside, the way an attacker sees them.

Run it after `docker compose up`: it tests what the unit tests can't, such as
the kid path walking out of /app/keys inside the container.

    python3 smoke_test.py            exit code 0 when every check passes
"""

import hashlib
import hmac
import http.client
import json
import sys

from jwt_core import b64url_decode, b64url_encode

HOST = "127.0.0.1"
INSTANCES = {8001: "vuln-hs", 8002: "vuln-rs", 8003: "secure-hs", 8004: "secure-rs"}
KID_TRAVERSAL = "../../../../../../../dev/null"  # the extension's default payload


def get(port, path, token):
    conn = http.client.HTTPConnection(HOST, port, timeout=5)
    conn.request("GET", path, headers={"Cookie": "session=" + token})
    status = conn.getresponse().status
    conn.close()
    return status


def login(port):
    conn = http.client.HTTPConnection(HOST, port, timeout=5)
    conn.request("POST", "/login", body="username=wiener&password=peter",
                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    cookie = conn.getresponse().getheader("Set-Cookie", "")
    conn.close()
    return cookie.split(";")[0].split("=", 1)[1], cookie


def segment(obj):
    return b64url_encode(json.dumps(obj).encode())


def forge_unsigned(token):
    header, payload, _ = token.split(".")
    header = json.loads(b64url_decode(header))
    return segment({**header, "alg": "none"}) + "." + payload + "."


def forge_kid(token):
    header, payload, _ = token.split(".")
    header = segment({**json.loads(b64url_decode(header)), "kid": KID_TRAVERSAL})
    mac = hmac.new(b"", (header + "." + payload).encode(), hashlib.sha256).digest()
    return header + "." + payload + "." + b64url_encode(mac)


def main():
    failures = 0

    def check(name, ok):
        nonlocal failures
        failures += not ok
        print(("ok    " if ok else "FAIL  ") + name)

    for port, name in INSTANCES.items():
        vulnerable = name.startswith("vuln")
        token, cookie = login(port)
        check(f"{name}: wiener can log in", get(port, "/my-account", token) == 200)
        check(f"{name}: cookie flags {'missing' if vulnerable else 'set'}",
              ("HttpOnly" in cookie) != vulnerable)
        accepted = get(port, "/my-account", forge_unsigned(token)) == 200
        check(f"{name}: alg:none {'accepted' if vulnerable else 'refused'}", accepted == vulnerable)
        if name.endswith("hs"):
            accepted = get(port, "/my-account", forge_kid(token)) == 200
            check(f"{name}: kid {KID_TRAVERSAL} {'accepted' if vulnerable else 'refused'}",
                  accepted == vulnerable)

    print("all checks passed" if failures == 0 else f"{failures} check(s) failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
