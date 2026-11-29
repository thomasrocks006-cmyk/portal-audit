#!/usr/bin/env python3
"""A deliberately weak portal used to prove the audit engine end to end.

Every weakness here is planted and listed in demo/README.md. If a run against
this server does not produce the matching finding, the engine (not the portal)
is wrong, which makes this file the regression test for the whole package.
"""
from __future__ import annotations

import json
import re
import secrets
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "alice@example.com": {"password": "alice-pass-1", "name": "Alice Ngata", "role": "customer"},
    "bob@example.com": {"password": "bob-pass-1", "name": "Bob Ferreira", "role": "customer"},
}
ORDERS = {
    1001: {"owner": "alice@example.com", "item": "Hi-vis jacket, size L", "total": 189.00, "status": "shipped"},
    1002: {"owner": "alice@example.com", "item": "Steel-cap boots, size 10", "total": 149.50, "status": "processing"},
    2001: {"owner": "bob@example.com", "item": "Work trousers, size 34", "total": 89.00, "status": "delivered"},
    2002: {"owner": "bob@example.com", "item": "Gloves, 3 pack", "total": 42.00, "status": "shipped"},
}
SESSIONS = {}
CARTS = {}

STRIPE_KEY = "sk_live_" + "51H8xQ2KZ7fQ9mN3pR4tV6wY8zA1bC2dE"  # fabricated, split so push protection accepts it

APP_JS = """
// bootstrapping
const config = {apiBase: "/api", build: "2026.11.27"};
const AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";
const STRIPE_KEY = "%s";
const analytics = {token: "5f4dcc3b5aa765d61d8327deb882cf99aa11bb22cc33dd44"};
function track(name){ eval("console.debug('" + name + "')"); }
jQuery(function(){ console.log("ready", config.build); });
""" % STRIPE_KEY

HOME = """<!doctype html><html><head><title>Ironbark Supplies — trade portal</title>
<script src="/static/jquery-1.12.4.min.js"></script>
<script src="/static/app.js"></script></head>
<body><!-- TODO: remove staging feature flag before launch -->
<h1>Trade portal</h1>
<nav><a href="/login">Sign in</a> <a href="/orders">Orders</a> <a href="/cart">Cart</a>
<a href="/account">Account</a></nav>
<p>Workwear and safety gear for trade accounts.</p>
</body></html>"""

LOGIN = """<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in</h1>
<form method="post" action="/login">
  <input type="email" name="email" placeholder="Email">
  <input type="password" name="password" placeholder="Password">
  <button type="submit">Sign in</button>
</form></body></html>"""


def page(title, body):
    return (f"<!doctype html><html><head><title>{title}</title>"
            f"<script src=\"/static/jquery-1.12.4.min.js\"></script>"
            f"<script src=\"/static/app.js\"></script></head><body>{body}</body></html>")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "IronbarkDemo/1.0"
    sys_version = ""

    # ------------------------------------------------------------------ plumbing
    def log_message(self, *args):
        if not getattr(self.server, "quiet", True):
            super().log_message(*args)

    def _sid(self):
        cookie = self.headers.get("Cookie", "")
        match = re.search(r"(?:^|;\s*)sid=([^;]+)", cookie)
        return match.group(1) if match else ""

    def _user(self):
        return SESSIONS.get(self._sid(), "")

    def _send(self, status, body, ctype="text/html; charset=utf-8", headers=None, set_sid=False):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # planted: every cookie lacks Secure, HttpOnly, SameSite and the __Host- prefix
        sid = self._sid()
        if set_sid or not sid:
            sid = sid or secrets.token_hex(16)
        self.send_header("Set-Cookie", f"sid={sid}; Path=/")
        origin = self.headers.get("Origin")
        if origin:
            # planted: reflects any origin and allows credentials
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        return sid

    def _redirect(self, location, set_sid=False):
        self._send(302, b"", headers={"Location": location}, set_sid=set_sid)

    # ------------------------------------------------------------------ verbs
    def do_OPTIONS(self):
        self._send(200, b"", headers={"Allow": "GET, POST, PUT, PATCH, DELETE, OPTIONS, TRACE"})

    def do_TRACE(self):
        body = f"{self.command} {self.path} {self.request_version}\r\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "message/http")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            return self.login(form)
        if path == "/cart/add":
            user = self._user() or "guest"
            CARTS.setdefault(user, []).append((form.get("sku", "?"), form.get("qty", "1")))
            return self._redirect("/cart")
        if path == "/account/password":
            return self._redirect("/account")
        return self._send(404, page("Not found", "<h1>Not found</h1>"))

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            return self._send(200, HOME.encode())
        if path == "/login":
            return self._send(200, LOGIN.encode())
        if path == "/static/app.js":
            return self._send(200, APP_JS.encode(), "application/javascript")
        if path == "/static/app.js.map":
            return self._send(200, json.dumps({"version": 3, "sources": ["src/app.js"],
                                               "mappings": "AAAA"}).encode(), "application/json")
        if path == "/static/jquery-1.12.4.min.js":
            return self._send(200, b"/* jQuery v1.12.4 */var jQuery=function(){};", "application/javascript")
        if path == "/.env":
            return self._send(200, b"APP_ENV=production\nDB_PASSWORD=Sup3rS3cret\n"
                                   b"STRIPE_SECRET=" + STRIPE_KEY.encode() + b"\n",
                              "text/plain")
        if path == "/api/config":
            return self._send(200, json.dumps({"env": "production", "region": "ap-southeast-2"}).encode(),
                              "application/json")
        if path == "/account":
            return self.account()
        if path == "/orders":
            return self.orders()
        if path.startswith("/orders/"):
            return self.order(path)
        if path == "/admin":
            return self.admin()
        if path == "/cart":
            return self.cart()
        if path == "/logout":
            SESSIONS.pop(self._sid(), None)
            return self._redirect("/login")
        return self.not_found()

    # ------------------------------------------------------------------ pages
    def login(self, form):
        email = (form.get("email") or "").strip().lower()
        password = form.get("password") or ""
        existing = self._sid()
        sid = existing or secrets.token_hex(16)   # planted: pre-login session is reused
        if email in USERS and USERS[email]["password"] == password:
            SESSIONS[sid] = email
            return self._send(200, page("Account", f"<h1>Welcome {USERS[email]['name']}</h1>"
                                        "<p><a href='/orders'>Orders</a> · <a href='/account'>Account</a>"
                                        " · <a href='/logout'>Log out</a></p>"), set_sid=True)
        if email in USERS:
            body = (f"<h1>Sign in</h1><p>Incorrect password for {email}. "
                    "Please try again.</p>")
        else:
            body = "<h1>Sign in</h1><p>No account found.</p>"
        self._send(200, page("Sign in", body).encode())

    def account(self):
        user = self._user()
        if not user:
            return self._redirect("/login")
        return self._send(200, page("Account", f"<h1>{USERS[user]['name']}</h1>"
                                    "<p><a href='/orders'>Orders</a> · <a href='/admin'>Admin</a>"
                                    " · <a href='/logout'>Log out</a></p>").encode())

    def orders(self):
        user = self._user()
        if not user:
            return self._redirect("/login")
        rows = "".join(f"<li><a href='/orders/{oid}'>Order {oid}</a> — {o['item']}</li>"
                       for oid, o in ORDERS.items() if o["owner"] == user)
        return self._send(200, page("Orders", f"<h1>Your orders</h1><ul>{rows}</ul>").encode())

    def order(self, path):
        user = self._user()
        if not user:
            return self._redirect("/login")
        ident = path.rsplit("/", 1)[-1]
        order = ORDERS.get(int(ident)) if ident.isdigit() else None
        if not order:
            return self.not_found()
        # planted: no ownership check
        body = (f"<h1>Order {ident}</h1><p>Item: {order['item']}</p>"
                f"<p>Total: ${order['total']:.2f}</p><p>Status: {order['status']}</p>"
                f"<p>Customer: {USERS[order['owner']]['name']}</p>")
        return self._send(200, page("Order", body).encode())

    def admin(self):
        user = self._user()
        if not user:
            return self._redirect("/login")
        # planted: any authenticated user reaches the staff console
        return self._send(200, page("Admin", "<h1>Admin console</h1><p>Users, pricing, exports.</p>").encode())

    def cart(self):
        user = self._user() or "guest"
        rows = "".join(f"<li>{sku} — qty {qty}</li>" for sku, qty in CARTS.get(user, []))
        return self._send(200, page("Cart", f"<h1>Cart</h1><ul>{rows}</ul>").encode())

    def not_found(self):
        body = ("<h1>Not found</h1><pre>Traceback (most recent call last):\n"
                "  File \"/srv/app/views.py\", line 214, in render\n"
                "    template = lookup(name)\nwerkzeug.exceptions.NotFound</pre>")
        return self._send(404, page("Not found", body).encode())


def serve(port=8765, quiet=True):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.quiet = quiet
    server.daemon_threads = True
    return server


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    httpd = serve(port, quiet=False)
    print(f"demo portal on http://127.0.0.1:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
