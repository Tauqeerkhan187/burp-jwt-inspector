"""HTML pages of the demo shop. Every value that comes from a token is escaped."""

import secrets
from html import escape

# /tips shows a random one per request: a public page that changes on every
# load, like a page with ads or news. The same for guests and users, so a
# forged token can't be proven there and the extension must say INCONCLUSIVE.
TIPS = (
    "Use a password manager and a different password for every site.",
    "Turn on two-factor authentication wherever you can.",
    "Check the address bar before you type a password.",
    "Keep your browser and operating system up to date.",
    "Be careful with links in unexpected emails.",
    "Back up your files and test that the backups restore.",
)

STYLE = """
body { font-family: sans-serif; max-width: 46rem; margin: 2rem auto; padding: 0 1rem; color: #222; }
.banner { background: #b00020; color: #fff; padding: .6rem 1rem; border-radius: 4px; }
nav a { margin-right: 1rem; }
footer { margin-top: 3rem; color: #666; font-size: .85rem; }
.error { color: #b00020; }
"""


def layout(title: str, body: str, instance: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>{escape(title)} - JWT demo shop</title><style>{STYLE}</style></head>
<body>
<p class="banner">Deliberately vulnerable demo for burp-jwt-inspector. Never expose it to a network.</p>
<nav><a href="/">Home</a><a href="/my-account">My account</a><a href="/admin">Admin panel</a><a href="/tips">Security tips</a></nav>
<h1>{escape(title)}</h1>
{body}
<footer>{escape(instance)}</footer>
</body>
</html>
"""


def home(username, export_link: str) -> str:
    if username is None:
        return """<p>Welcome, guest. Log in to see your dashboard.</p>
<p><a href="/login">Log in</a></p>"""
    return f"""<p>Signed in as <strong>{escape(username)}</strong>.</p>
<h2>Your dashboard</h2>
<p>Recent orders: none yet. Saved addresses: none yet.</p>
<p><a href="{escape(export_link)}">Export my data</a> | <a href="/logout">Log out</a></p>"""


def tips() -> str:
    return "<p>Tip of the moment: " + escape(secrets.choice(TIPS)) + "</p>"


def login(error: str = "") -> str:
    message = f'<p class="error">{escape(error)}</p>' if error else ""
    return f"""{message}
<form method="post" action="/login">
<p><label>Username <input name="username" autocomplete="username"></label></p>
<p><label>Password <input name="password" type="password" autocomplete="current-password"></label></p>
<p><button>Log in</button></p>
</form>
<p>Demo account: wiener / peter</p>"""


def my_account(username: str, email: str) -> str:
    return f"""<p>Your username is <strong>{escape(username)}</strong>.</p>
<p>Your email is {escape(email)}.</p>"""


def admin(users) -> str:
    rows = "".join(f"<li>{escape(name)}</li>" for name in users)
    return f"<p>Welcome to the admin panel. Registered users:</p><ul>{rows}</ul>"


def admin_refused() -> str:
    return "<p>Admin interface only available if logged in as an administrator.</p>"


def not_found() -> str:
    return "<p>Page not found.</p>"
