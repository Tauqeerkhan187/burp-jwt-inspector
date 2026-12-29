"""A deliberately vulnerable web shop that logs users in with JWTs.

It is the test target for burp-jwt-inspector: every attack the extension can
forge works against one of the flaws here, and with --flaws none every attack
must fail. NEVER expose it to a network. It listens on 127.0.0.1 unless you pass
--allow-non-loopback, which only the Docker image does (Docker then publishes
the port on 127.0.0.1 only).

    python3 server.py --alg HS256 --flaws all --port 8001
    python3 server.py --alg RS256 --flaws none --port 8004

Standard library only, Python 3.9 or newer.
"""

import argparse
import hmac
import ipaddress
import json
import secrets
import sys
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import jwt_core
import pages
from jwt_core import InvalidToken, TokenService

# Flaws in how the token travels, on top of jwt_core.TOKEN_FLAWS.
TRANSPORT_FLAWS = ("cookie_flags", "token_in_url")
ALL_FLAWS = jwt_core.TOKEN_FLAWS + TRANSPORT_FLAWS

COOKIE = "session"
MAX_FORM_BYTES = 4096
KEYS_DIR = Path(__file__).resolve().parent / "keys"

ACCOUNTS = {
    "wiener": ("peter", "wiener@example.com"),
    "carlos": ("montoya", "carlos@example.com"),
    # Nobody knows this password: the only way in is a forged token.
    "administrator": (secrets.token_urlsafe(24), "admin@example.com"),
}

# Sent on every page. They aren't part of the lab, so they are always on.
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


class DemoApp:
    """Everything one instance needs: its token service and its flaws."""

    def __init__(self, alg: str, flaws, quiet: bool = False):
        self.flaws = frozenset(flaws)
        self.tokens = TokenService(alg, self.flaws & set(jwt_core.TOKEN_FLAWS), KEYS_DIR)
        self.quiet = quiet
        on = ", ".join(f for f in ALL_FLAWS if f in self.flaws) or "none (secure)"
        self.instance = f"Instance: {alg}, flaws: {on}"

    def cookie_header(self, token: str) -> str:
        cookie = f"{COOKIE}={token}; Path=/"
        # FLAW cookie_flags: scripts can read the cookie (no HttpOnly), it goes
        # over plain HTTP (no Secure) and to cross-site requests (no SameSite).
        if "cookie_flags" not in self.flaws:
            cookie += "; HttpOnly; Secure; SameSite=Strict"
        return cookie


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "jwt-demo"
    sys_version = ""  # don't advertise the Python version

    @property
    def app(self) -> DemoApp:
        return self.server.app

    # Routing

    def do_GET(self):
        url = urlsplit(self.path)
        routes = {
            "/": self.home,
            "/login": self.login_form,
            "/logout": self.logout,
            "/my-account": self.my_account,
            "/admin": self.admin,
            "/export": self.export,
            "/tips": self.tips,
            "/.well-known/jwks.json": self.jwks,
            "/health": self.health,
        }
        handler = routes.get(url.path)
        if handler is None:
            self.send_page(404, "Not found", pages.not_found())
        else:
            handler(parse_qs(url.query))

    def do_POST(self):
        if urlsplit(self.path).path == "/login":
            self.login()
        else:
            self.send_page(404, "Not found", pages.not_found())

    # Pages

    def home(self, query):
        user = self.current_user(query)
        self.send_page(200, "Home", pages.home(user, self.export_link()))

    def login_form(self, query):
        self.send_page(200, "Log in", pages.login())

    def login(self):
        form = self.read_form()
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        account = ACCOUNTS.get(username)
        if account is None or not hmac.compare_digest(account[0].encode(), password.encode()):
            self.send_page(200, "Log in", pages.login("Invalid username or password."))
            return
        token = self.app.tokens.issue(username)
        self.redirect("/my-account", {"Set-Cookie": self.app.cookie_header(token)})

    def logout(self, query):
        self.redirect("/", {"Set-Cookie": f"{COOKIE}=; Path=/; Max-Age=0"})

    def my_account(self, query):
        user = self.current_user(query)
        if user is None:
            self.redirect("/login")
            return
        self.send_page(200, "My account", pages.my_account(user, self.email_of(user)))

    def admin(self, query):
        if self.current_user(query) != "administrator":
            self.send_page(401, "Admin panel", pages.admin_refused())
            return
        self.send_page(200, "Admin panel", pages.admin(sorted(ACCOUNTS)))

    def export(self, query):
        user = self.current_user(query, allow_url_token=True)
        if user is None:
            self.send_json(401, {"error": "log in first"})
            return
        self.send_json(200, {"username": user, "email": self.email_of(user), "orders": []})

    def tips(self, query):
        self.send_page(200, "Security tips", pages.tips())

    def jwks(self, query):
        keys = self.app.tokens.jwks()
        if keys is None:
            self.send_json(404, {"error": "this server signs with HS256 and has no public key"})
        else:
            self.send_json(200, keys)

    def health(self, query):
        self.send_json(200, {"status": "ok"})

    # Tokens

    def current_user(self, query, allow_url_token: bool = False):
        """The token's subject, or None for a guest (no token, or an invalid one)."""
        token = self.token_from_header() or self.token_from_cookie()
        if token is None and allow_url_token and "token_in_url" in self.app.flaws:
            # FLAW token_in_url: the export link carries the token in the URL,
            # where it ends up in browser history, logs and Referer headers.
            token = query.get("token", [None])[0]
        if token is None:
            return None
        try:
            return self.app.tokens.verify(token)["sub"]
        except InvalidToken:
            return None

    def token_from_header(self):
        auth = self.headers.get("Authorization", "")
        scheme, _, value = auth.partition(" ")
        if scheme.lower() != "bearer" or not value.strip():
            return None
        return value.strip()

    def token_from_cookie(self):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        morsel = cookies.get(COOKIE)
        if morsel is None or not morsel.value:
            return None
        return morsel.value

    def export_link(self) -> str:
        if "token_in_url" not in self.app.flaws:
            return "/export"
        token = self.token_from_header() or self.token_from_cookie() or ""
        return "/export?token=" + token

    @staticmethod
    def email_of(user: str) -> str:
        # A forged token can name a user that doesn't exist.
        return ACCOUNTS[user][1] if user in ACCOUNTS else "unknown"

    # Responses

    def read_form(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if not 0 < length <= MAX_FORM_BYTES:
            return {}
        return parse_qs(self.rfile.read(length).decode("utf-8", "replace"))

    def send_page(self, status: int, title: str, body: str):
        html = pages.layout(title, body, self.app.instance)
        self.send_body(status, html.encode("utf-8"), "text/html; charset=utf-8")

    def send_json(self, status: int, obj):
        self.send_body(status, json.dumps(obj).encode("utf-8"), "application/json")

    def redirect(self, location: str, headers=None):
        self.send_body(302, b"", "text/plain", {"Location": location, **(headers or {})})

    def send_body(self, status: int, data: bytes, content_type: str, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in {**SECURITY_HEADERS, **(headers or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):
        if not self.app.quiet:
            sys.stderr.write("%s %s\n" % (self.log_date_time_string(), format % args))


# Start-up

def build_server(host: str, port: int, alg: str, flaws, quiet: bool = False) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), DemoHandler)
    server.daemon_threads = True
    server.app = DemoApp(alg, flaws, quiet)
    return server


def parse_flaws(text: str):
    if text == "all":
        return set(ALL_FLAWS)
    if text == "none":
        return set()
    flaws = {f.strip() for f in text.split(",") if f.strip()}
    unknown = flaws - set(ALL_FLAWS)
    if unknown:
        raise argparse.ArgumentTypeError(
            "unknown flaw(s): " + ", ".join(sorted(unknown)) + ". Known: " + ", ".join(ALL_FLAWS))
    return flaws


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(description="Deliberately vulnerable JWT demo shop.")
    parser.add_argument("--alg", choices=("HS256", "RS256"), default="HS256")
    parser.add_argument("--flaws", type=parse_flaws, default="all",
                        help="all, none, or a comma-separated list of: " + ", ".join(ALL_FLAWS))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--allow-non-loopback", action="store_true",
                        help="listen on a non-loopback address (only for the Docker image)")
    args = parser.parse_args(argv)  # argparse runs the "all" default through parse_flaws too
    if not is_loopback(args.host) and not args.allow_non_loopback:
        parser.error(f"refusing to listen on {args.host}: this server is deliberately vulnerable")

    if args.alg == "RS256":
        print("Generating an RSA key...", flush=True)
    server = build_server(args.host, args.port, args.alg, args.flaws)
    print("!" * 72)
    print("  DELIBERATELY VULNERABLE demo server. Do not expose it to a network.")
    print("  " + server.app.instance)
    print(f"  Listening on http://{args.host}:{args.port}/  (log in as wiener / peter)")
    print("!" * 72, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
