"""The sign-in pages Auth shows for an OpenID authorization request. Plain HTML, no scripts, nothing from outside."""
from __future__ import annotations

from html import escape

_STYLE = (
    "body{font:16px system-ui,sans-serif;background:#f4f6f8;margin:0;display:flex;min-height:100vh;"
    "align-items:center;justify-content:center}main{background:#fff;padding:32px;border-radius:8px;"
    "width:340px;box-shadow:0 1px 4px rgba(0,0,0,.15)}h1{font-size:20px;margin:0 0 4px}"
    "p.sub{color:#555;margin:0 0 20px;font-size:14px}label{display:block;margin:12px 0 4px;font-size:14px}"
    "input{box-sizing:border-box;width:100%;padding:9px;border:1px solid #b6bec6;border-radius:4px;font:inherit}"
    "button{margin-top:20px;width:100%;padding:10px;border:0;border-radius:4px;background:#0b5cad;color:#fff;"
    "font:inherit;cursor:pointer}p.err{color:#b00020;font-size:14px;margin:12px 0 0}a{color:#0b5cad;font-size:14px}"
)


def _page(title: str, body: str) -> str:
    return (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head><body><main>{body}</main></body></html>"
    )


def sign_in(txn_id: str, product: str, *, error: str | None = None, username: str = "") -> str:
    err = f"<p class=err role=alert>{escape(error)}</p>" if error else ""
    return _page("Sign in", (
        f"<h1>Sign in</h1><p class=sub>to {escape(product)}</p>"
        "<form method=post action='/oauth/authorize/signin'>"
        f"<input type=hidden name=txn value='{escape(txn_id, quote=True)}'>"
        "<label for=u>Username</label>"
        f"<input id=u name=username autocomplete=username autocapitalize=none spellcheck=false required "
        f"autofocus value='{escape(username, quote=True)}'>"
        "<label for=p>Password</label><input id=p name=password type=password autocomplete=current-password required>"
        f"<button type=submit>Sign in</button>{err}</form>"
    ))


def second_factor(txn_id: str, challenge: str, product: str, *, error: str | None = None) -> str:
    err = f"<p class=err role=alert>{escape(error)}</p>" if error else ""
    return _page("Verification code", (
        f"<h1>Verification code</h1><p class=sub>to {escape(product)}</p>"
        "<form method=post action='/oauth/authorize/second-factor'>"
        f"<input type=hidden name=txn value='{escape(txn_id, quote=True)}'>"
        f"<input type=hidden name=challenge value='{escape(challenge, quote=True)}'>"
        "<label for=c>Code from your authenticator app, or a recovery code</label>"
        "<input id=c name=code autocomplete=one-time-code autocapitalize=none spellcheck=false required autofocus>"
        f"<button type=submit>Continue</button>{err}</form>"
    ))


def message(title: str, text: str) -> str:
    return _page(title, f"<h1>{escape(title)}</h1><p class=sub>{escape(text)}</p>")


def enrol(txn_id: str, ticket: str, product: str, secret: str, uri: str, *, error: str | None = None) -> str:
    err = f"<p class=err role=alert>{escape(error)}</p>" if error else ""
    return _page("Set up a second factor", (
        f"<h1>Set up a second factor</h1><p class=sub>{escape(product)} requires one for this account.</p>"
        "<p class=sub>In an authenticator app choose &ldquo;enter a setup key&rdquo; and type this key "
        "(or open the link on this device), then enter the 6-digit code it shows.</p>"
        f"<p><strong style='letter-spacing:1px;word-break:break-all'>{escape(secret)}</strong></p>"
        f"<p><a href='{escape(uri, quote=True)}'>Open in an authenticator app</a></p>"
        "<form method=post action='/oauth/authorize/enrol'>"
        f"<input type=hidden name=txn value='{escape(txn_id, quote=True)}'>"
        f"<input type=hidden name=ticket value='{escape(ticket, quote=True)}'>"
        "<label for=c>6-digit code</label>"
        "<input id=c name=code inputmode=numeric autocomplete=one-time-code required autofocus>"
        f"<button type=submit>Turn on</button>{err}</form>"
    ))


def recovery_codes(txn_id: str, ticket: str, product: str, codes: list[str]) -> str:
    items = "".join(f"<li><code>{escape(c)}</code></li>" for c in codes)
    return _page("Save your recovery codes", (
        f"<h1>Save your recovery codes</h1><p class=sub>For {escape(product)}. Each works once if you lose your "
        "device. They are shown only now.</p>"
        f"<ul style='padding-left:20px;line-height:1.8'>{items}</ul>"
        "<form method=post action='/oauth/authorize/enrolled'>"
        f"<input type=hidden name=txn value='{escape(txn_id, quote=True)}'>"
        f"<input type=hidden name=ticket value='{escape(ticket, quote=True)}'>"
        "<button type=submit>I have saved them &mdash; continue</button></form>"
    ))
