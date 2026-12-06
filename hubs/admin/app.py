"""Hubs admin web app (stdlib only). Served behind Nginx Proxy Manager at hubs.insider.co.tz.

Security model:
- Own login (scrypt-hashed admin passwords created with `./hubs admin add`; no defaults).
- Session cookie: random token, only its SHA-256 stored; HttpOnly, SameSite=Strict, Secure (+__Host- prefix).
- CSRF token per session on every POST, plus Origin check.
- Login rate limit per client IP and per-account lockout.
- Every site route re-checks scope server-side: platform admins see all sites, site admins only theirs.
- No docker.sock, no RADIUS secrets mounted. RADIUS keeps running if this app stops.
"""
from __future__ import annotations

import hashlib
import html
import os
import secrets
import sys
import threading
import time
import urllib.parse
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hubsctl import core, hotspot, identity, notify, ops, qr  # noqa: E402
from platform_pages import PlatformMixin  # noqa: E402
from tenant_pages import TenantMixin  # noqa: E402
from browsing_pages import BrowsingMixin  # noqa: E402
from policy_pages import PolicyMixin  # noqa: E402
from public import PublicMixin  # noqa: E402
from hubsctl.core import HubsError  # noqa: E402

SECURE = os.environ.get("HUBS_COOKIE_SECURE", "1") == "1"
COOKIE = "__Host-hubs" if SECURE else "hubs_session"
LOCK_AFTER, LOCK_SECONDS = 5, 15 * 60
IP_WINDOW, IP_MAX = 15 * 60, 20
PORT = int(os.environ.get("HUBS_ADMIN_PORT", "8080"))
# Insider Apps single sign-on: NPM's auth_request gate (apps.insider.co.tz) sends
# X-Portal-User plus X-Portal-Secret. Trusted only when the secret matches, and only
# for usernames that also exist as enabled Hubs admins (roles/scope stay in Hubs).
PORTAL_SECRET = os.environ.get("HUBS_PORTAL_SECRET", "")
PORTAL_URL = os.environ.get("HUBS_PORTAL_URL", "https://apps.insider.co.tz")
# Public host names the browser uses (Origin check). NPM sends Host = the upstream
# container name, so the request's own Host alone is not enough behind the proxy.
PUBLIC_HOSTS = {h.strip().lower() for h in os.environ.get("HUBS_PUBLIC_HOSTS", "hubs.insider.co.tz").split(",") if h.strip()}

_ip_hits: dict[str, list[float]] = {}
_ip_lock = threading.Lock()


def ip_limited(ip: str, count: bool = False) -> bool:
    """True when this address has had too many FAILED sign-ins in the window. Successful sign-ins never count."""
    t = time.time()
    with _ip_lock:
        hits = [h for h in _ip_hits.get(ip, []) if t - h < IP_WINDOW]
        if count:
            hits.append(t)
        _ip_hits[ip] = hits
        if len(_ip_hits) > 10000:
            _ip_hits.clear()
        return len(hits) > IP_MAX


def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def fmt_ts(v) -> str:
    if v in (None, ""):
        return "never"
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.gmtime(int(v))) + " UTC"
    except (TypeError, ValueError):
        return str(v)


CSS = """
:root{--charcoal:#2B2D31;--red:#ED1F27;--btn:#D0161D;--bg:#f4f4f5;--muted:#6b6e76}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--charcoal)}
header a{margin-right:14px}header{background:var(--charcoal);color:#fff;padding:14px 24px;display:flex;align-items:center;gap:16px;
  border-bottom:6px solid var(--red);background-image:repeating-linear-gradient(135deg,transparent 0 22px,rgba(237,31,39,.12) 22px 30px)}
header b{font-size:20px;letter-spacing:.5px}header .sp{flex:1}header a{color:#fff;text-decoration:none;opacity:.9}
main{max-width:1100px;margin:24px auto;padding:0 16px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:16px}
.card{background:#fff;border-radius:16px;padding:18px 20px;box-shadow:0 1px 3px rgba(0,0,0,.08);border-top:4px solid var(--red)}
.card h2{margin:0 0 6px;font-size:18px}.card a.title{color:inherit;text-decoration:none}
.kv{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;font-size:14px}.kv span:nth-child(odd){color:var(--muted)}
.btn,button{display:inline-block;border:0;border-radius:999px;padding:8px 18px;background:var(--btn);color:#fff;font-weight:600;cursor:pointer;text-decoration:none;font-size:14px}
.btn.alt,button.alt{background:#e4e4e7;color:var(--charcoal)}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:16px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08)}
th,td{padding:10px 12px;text-align:left;font-size:14px;border-bottom:1px solid #eee}th{background:#fafafa;color:var(--muted);font-weight:600}
td form{display:inline}input,select{padding:9px 12px;border:1px solid #d4d4d8;border-radius:999px;font-size:14px}
input[type=checkbox]{padding:0}textarea{border:1px solid #d4d4d8;border-radius:12px;padding:10px}
.flash{padding:12px 16px;border-radius:12px;margin-bottom:16px;background:#fff;border-left:6px solid var(--red)}
.ok{border-left-color:#16a34a}.pw{font-family:ui-monospace,monospace;font-size:18px;background:#f4f4f5;padding:4px 10px;border-radius:8px}
.login{max-width:380px;margin:80px auto}.login .card{padding:28px}.login input{width:100%;margin:6px 0 14px}
.tag{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;background:#dcfce7;color:#166534}
.tag.off{background:#fee2e2;color:#991b1b}.muted{color:var(--muted);font-size:13px}
.tabs{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 16px}.tabs a{padding:7px 16px;border-radius:999px;background:#e4e4e7;color:var(--charcoal);text-decoration:none;font-size:14px;font-weight:600}
.tabs a.on{background:var(--charcoal);color:#fff}.mb{margin-bottom:16px}.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:12px;margin-bottom:16px}
.stat{background:#fff;border-radius:16px;padding:14px 16px;box-shadow:0 1px 3px rgba(0,0,0,.08)}.stat b{display:block;font-size:22px}
.stat span{color:var(--muted);font-size:13px}.num{text-align:right;font-variant-numeric:tabular-nums}
.vgrid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.voucher{border:1px dashed #a1a1aa;border-radius:12px;padding:12px;text-align:center;background:#fff;break-inside:avoid}
.voucher .qr{width:110px;margin:6px auto 0}.voucher .qr svg{width:100%;height:auto;display:block}.voucher b{display:block;font-family:ui-monospace,monospace;font-size:20px;letter-spacing:2px;margin:6px 0}.voucher span{font-size:12px;color:var(--muted)}
@media(min-width:800px){.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}}
textarea.code{width:100%;font-family:ui-monospace,monospace;font-size:12px}.logo-prev{max-height:80px;max-width:220px}
@media print{header,.noprint,.tabs{display:none}main{margin:0;max-width:none}body{background:#fff}}
"""


class App(TenantMixin, PlatformMixin, PublicMixin, BrowsingMixin, PolicyMixin, BaseHTTPRequestHandler):
    server_version = "hubs-admin"
    sys_version = ""

    # ------------------------------------------------------------------ plumbing
    def log_message(self, fmt, *args):  # no query strings, no bodies
        sys.stderr.write(f"{self.client_ip()} {self.command} {self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}\n")

    def client_ip(self) -> str:
        return self.headers.get("X-Real-IP") or self.client_address[0]

    def send(self, code: int, body: str | bytes, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")  # no-referrer makes browsers send Origin: null on POST
        headers = dict(headers or {})
        self.send_header("Content-Security-Policy", headers.pop("Content-Security-Policy", None) or
                         "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def redirect(self, to: str, headers=None):
        h = {"Location": to}
        h.update(headers or {})
        self.send(303, "", headers=h)

    def form(self) -> dict:
        """Returns first values; all values are in self.multi (checkbox lists). Accepts
        urlencoded and multipart (CSV upload). Max 1 MB."""
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1024 * 1024:
            raise HubsError("request too large (max 1 MB)")
        raw = self.rfile.read(n)
        ctype = self.headers.get("Content-Type", "")
        multi: dict[str, list[str]] = {}
        self.files: dict[str, bytes] = {}
        if ctype.startswith("multipart/form-data"):
            from email import policy
            from email.parser import BytesParser
            msg = BytesParser(policy=policy.HTTP).parsebytes(
                b"Content-Type: " + ctype.encode("latin-1") + b"\r\nMIME-Version: 1.0\r\n\r\n" + raw)
            for part in msg.iter_parts():
                name = part.get_param("name", header="content-disposition")
                if name:
                    data = part.get_payload(decode=True) or b""
                    if part.get_filename() is not None and data:
                        self.files.setdefault(name, data)
                    multi.setdefault(name, []).append(data.decode("utf-8-sig", "replace"))
        else:
            multi = urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        self.multi = multi
        return {k: v[0] for k, v in multi.items()}

    def db(self):
        return core.control()

    # ------------------------------------------------------------------ auth
    def session(self):
        """Current admin session, or None. Enforces the idle and maximum lifetimes live (Settings page);
        why a session ended is kept in self.ended for the login page."""
        self.ended = None
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        if COOKIE not in c:
            return None
        th = hashlib.sha256(c[COOKIE].value.encode()).hexdigest()
        con = self.db()
        try:
            r = con.execute("""SELECT s.csrf, s.created_at, s.last_seen, a.username, a.role, a.sites, a.tenant
                               FROM admin_sessions s JOIN admins a ON a.username=s.username
                               WHERE s.token_hash=? AND a.disabled=0""", (th,)).fetchone()
            if not r:
                return None
            t = core.now()
            idle, maxh = core.session_limits(con, r["role"])
            seen = r["last_seen"] or r["created_at"]
            if t - seen > idle * 60:
                self.ended = f"You were signed out after {idle} minutes without activity."
            elif t - r["created_at"] > maxh * 3600:
                self.ended = f"Your session reached its {maxh} hour limit. Please sign in again."
            if self.ended:
                return None  # the row stays as a marker: no silent portal re-login while this cookie is held
            if t - seen >= 30:
                con.execute("UPDATE admin_sessions SET last_seen=? WHERE token_hash=?", (t, th))
            if r["role"] == "platform":
                sites = None
            elif r["tenant"]:
                sites = [x["id"] for x in con.execute("SELECT id FROM sites WHERE tenant_id=?", (r["tenant"],))]
            else:
                sites = [x for x in r["sites"].split(",") if x]
            return {"user": r["username"], "role": r["role"], "csrf": r["csrf"], "token_hash": th, "sites": sites,
                    "tenant": r["tenant"]}
        finally:
            con.close()

    def start_session(self, con, username, role, via):
        """Insert a session row (caller holds a transaction) and return (token, cookie max-age)."""
        t = core.now()
        _, maxh = core.session_limits(con, role)
        token = secrets.token_urlsafe(32)
        con.execute("DELETE FROM admin_sessions WHERE expires_at<?", (t,))
        con.execute("INSERT INTO admin_sessions(token_hash,username,csrf,created_at,expires_at,last_seen) VALUES(?,?,?,?,?,?)",
                    (hashlib.sha256(token.encode()).hexdigest(), username, secrets.token_urlsafe(24), t, t + maxh * 3600, t))
        core.audit(con, f"web:{username}", "admin.login", None, f"via={via} ip={self.client_ip()}")
        return token, maxh * 3600

    def portal_user(self):
        """Username asserted by the portal gate, or None."""
        if not PORTAL_SECRET:
            return None
        got = self.headers.get("X-Portal-Secret", "")
        user = (self.headers.get("X-Portal-User") or "").strip().lower()
        if not user or not secrets.compare_digest(got.encode(), PORTAL_SECRET.encode()):
            return None
        return user if core.ADMIN_RE.match(user) else None

    def portal_sign_in(self, path):
        """Create a normal Hubs session for a portal-authenticated admin, then reload."""
        u = self.portal_user()
        if not u:
            return False
        con = self.db()
        r = con.execute("SELECT disabled, role FROM admins WHERE username=?", (u,)).fetchone()
        if not r or r["disabled"]:
            con.close()
            self.page("No Hubs access", f'<div class="card"><h2>No Hubs access</h2><p>You are signed in to Insider Apps as '
                      f'<b>{e(u)}</b>, but that name is not a Hubs admin. Ask a Hubs platform admin to run '
                      f'<code>./hubs admin add {e(u)}</code>.</p><p><a class="btn alt" href="{e(PORTAL_URL)}">Back to Insider Apps</a></p></div>',
                      code=403)
            return True
        with core.tx(con):
            token, age = self.start_session(con, u, r["role"], "portal")
        con.close()
        safe = path if path.startswith("/") and not path.startswith("//") else "/"
        self.redirect(safe, {"Set-Cookie": self.cookie(token, age)})
        return True

    def scoped_sites(self, sess):
        con = self.db()
        rows = core.sites(con)
        con.close()
        return [s for s in rows if sess["sites"] is None or s["id"] in sess["sites"]]

    def require_site(self, sess, site_id):
        """Server-side tenant check on every site action. 404 (not 403) to avoid probing."""
        for s in self.scoped_sites(sess):
            if s["id"] == site_id:
                return s
        return None

    def check_csrf(self, sess, f) -> bool:
        origin = self.headers.get("Origin")
        if origin:
            got = urllib.parse.urlparse(origin).netloc.lower()
            host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")).lower()
            if got != host and got not in PUBLIC_HOSTS:
                return False
        return secrets.compare_digest(f.get("csrf", ""), sess["csrf"])

    # ------------------------------------------------------------------ pages
    def page(self, title, body, sess=None, code=200):
        nav = ""
        if sess:
            audit = '<a href="/tenants">Tenants</a><a href="/admins">Admins</a><a href="/notifications">Notifications</a><a href="/settings">Settings</a><a href="/audit">Audit</a>' if sess["role"] == "platform" else (f'<a href="/tenants/{e(sess["tenant"])}">My portal</a>' if sess.get("tenant") else "")
            nav = (f'<a href="{e(PORTAL_URL)}">Insider Apps</a><a href="/">Sites</a>{audit}<span class="sp"></span><span class="muted" style="color:#ccc">'
                   f'{e(sess["user"])} · {e(sess["role"])}</span>'
                   f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{e(sess["csrf"])}">'
                   f'<button class="alt">Sign out</button></form>')
        self.send(code, f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)} · Insider Hubs</title>
<link rel="stylesheet" href="/app.css"></head><body><header><b>INSIDER HUBS</b>{nav}</header><main>{body}</main></body></html>""")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            if path == "/healthz":
                return self.send(200, "ok", "text/plain")
            if path == "/app.css":
                return self.send(200, CSS, "text/css")
            if path.startswith("/p/"):  # public pages: never the admin session or portal headers
                return self.pub_get(path, dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query)))
            qs0 = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query))
            tr = self.tenant_resolve(path.strip("/").split("/") if path.strip("/") else [])
            if tr:
                return self.tenant_get(tr[0], tr[1], qs0)
            sess = self.session()
            if sess and self.portal_user() and self.portal_user() != sess["user"]:
                sess = None  # portal user changed: do not keep the other admin's session
            resume = "resume=1" in (urllib.parse.urlparse(self.path).query or "")
            if not sess and not self.ended and path != "/login" and self.portal_sign_in(self.path):
                return
            if path == "/login":
                if not sess and (resume or not self.ended) and self.portal_sign_in("/"):
                    return
                return self.login_page(self.ended or "", resume_link=bool(self.ended and self.portal_user()))
            if not sess:
                return self.redirect("/login")
            if path == "/":
                return self.dashboard(sess)
            if path in ("/audit", "/admins", "/sites/new", "/settings", "/notifications"):
                if sess["role"] != "platform":
                    return self.page("Not found", "<p>Not found.</p>", sess, 404)
                return {"/audit": self.audit_page, "/admins": self.admins_page, "/sites/new": self.new_site_page,
                        "/settings": self.settings_page, "/notifications": self.notify_page}[path](sess)
            parts = path.strip("/").split("/")
            if parts[0] == "tenants":
                if len(parts) == 1 and sess["role"] == "platform":
                    return self.tenants_page(sess)
                if len(parts) == 2:
                    return self.tenant_edit_page(sess, parts[1])
                return self.page("Not found", "<p>Not found.</p>", sess, 404)
            if len(parts) >= 2 and parts[0] == "site":
                site = self.require_site(sess, parts[1])
                if not site:
                    return self.page("Not found", "<p>Not found.</p>", sess, 404)
                if len(parts) == 2:
                    return self.site_page(sess, site)
                if len(parts) == 3 and parts[2] == "import":
                    return self.import_page(sess, site)
                qs = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query))
                if len(parts) == 3 and parts[2] == "online":
                    return self.online_page(sess, site)
                if len(parts) == 3 and parts[2] == "registrations":
                    return self.registrations_page(sess, site)
                if len(parts) == 3 and parts[2] == "branding":
                    return self.branding_page(sess, site)
                if len(parts) == 3 and parts[2] == "plans":
                    return self.plans_page(sess, site)
                if len(parts) == 3 and parts[2] == "vouchers":
                    return self.vouchers_page(sess, site)
                if len(parts) == 4 and parts[2] == "vouchers":
                    return self.voucher_print(sess, site, urllib.parse.unquote(parts[3]))
                if len(parts) == 3 and parts[2] == "reports":
                    return self.reports_page(sess, site, qs)
                if len(parts) == 3 and parts[2] == "browsing":
                    return self.browsing_page(sess, site, qs)
                if len(parts) == 3 and parts[2] == "policy":
                    return self.policy_page(sess, site, show_script=qs.get("script") == "1")
                if len(parts) == 3 and parts[2] == "browsing.csv":
                    return self.browsing_csv(sess, site, qs)
                if len(parts) == 3 and parts[2] == "sessions.csv":
                    return self.csv_download(sess, site, "report.sessions",
                                             ops.sessions_csv(site["id"], self.days(qs), qs.get("start", ""), qs.get("end", "")),
                                             f"{site['id']}-sessions.csv")
                if len(parts) == 3 and parts[2] == "users.csv":
                    return self.csv_download(sess, site, "user.export", core.export_users_csv(site["id"]), f"{site['id']}-users.csv")
                if len(parts) == 3 and parts[2] == "routeros.rsc" and sess["role"] == "platform":
                    return self.routeros(sess, site)
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        except HubsError as ex:
            return self.page("Error", f'<div class="flash">{e(ex)}</div>', None, 400)
        except Exception as ex:  # noqa: BLE001 - never drop the connection; log the type only (values may hold secrets)
            sys.stderr.write(f"internal error on GET: {type(ex).__name__}\n")
            return self.send(500, "Internal error", "text/plain")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            if path.startswith("/p/") and path.rstrip("/").endswith("/dnslog"):
                return self.dns_ingest(path)  # router log upload: raw text body, token header
            f = self.form()
            if path.startswith("/p/"):
                return self.pub_post(path, f)
            tr = self.tenant_resolve(path.strip("/").split("/") if path.strip("/") else [])
            if tr:
                if not self.pub_origin_ok():
                    return self.tenant_page(tr[0], "Please try again", "<p>The form expired. Reload the page and try again.</p>", 403)
                return self.tenant_post(tr[0], tr[1], f)
            if path == "/login":
                return self.login(f)
            sess = self.session()
            if not sess:
                return self.login_page(self.ended or "", resume_link=bool(self.ended and self.portal_user())) if self.ended else self.redirect("/login")
            if not self.check_csrf(sess, f):
                return self.page("Forbidden", '<div class="flash">Form expired. Go back, reload and try again.</div>', sess, 403)
            if path == "/logout":
                con = self.db()
                con.execute("DELETE FROM admin_sessions WHERE token_hash=?", (sess["token_hash"],))
                con.close()
                return self.redirect("/login", {"Set-Cookie": self.cookie("", 0)})
            parts = path.strip("/").split("/")
            if parts[0] == "tenants":
                return self.tenants_action(sess, parts, f)
            if parts[0] in ("sites", "admins", "settings", "notifications"):
                if sess["role"] != "platform":
                    return self.page("Not found", "<p>Not found.</p>", sess, 404)
                return {"sites": self.sites_action, "admins": self.admins_action, "settings": self.settings_action,
                        "notifications": self.notify_action}[parts[0]](sess, parts, f)
            if len(parts) >= 3 and parts[0] == "site":
                site = self.require_site(sess, parts[1])
                if not site:
                    return self.page("Not found", "<p>Not found.</p>", sess, 404)
                if parts[2:] == ["import"]:
                    return self.import_action(sess, site, f)
                if parts[2] == "browsing":
                    return self.browsing_action(sess, site, parts[2:], f)
                if parts[2] == "policy":
                    r = self.policy_action(sess, site, parts[2:], f)
                    if r is not None:
                        return r
                return self.site_action(sess, site, parts[2:], f)
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        except HubsError as ex:
            sess = self.session()
            return self.page("Error", f'<div class="flash">{e(ex)}</div><a class="btn alt" href="/">Back</a>', sess, 400)
        except Exception as ex:  # noqa: BLE001
            sys.stderr.write(f"internal error on POST: {type(ex).__name__}\n")
            return self.send(500, "Internal error", "text/plain")

    # ------------------------------------------------------------------ login
    def cookie(self, value, max_age):
        attrs = f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
        return attrs + ("; Secure" if SECURE else "")

    def login_page(self, msg="", resume_link=False):
        flash = f'<div class="flash">{e(msg)}</div>' if msg else ""
        host = sorted(PUBLIC_HOSTS)[0] if PUBLIC_HOSTS else "hubs.insider.co.tz"
        if resume_link:
            resume = '<p><a class="btn alt" href="/login?resume=1">Continue with Insider Apps</a></p>'
        elif PORTAL_SECRET:
            resume = (f'<p><a class="btn alt" href="{e(PORTAL_URL)}/login?next={urllib.parse.quote("https://" + host + "/", safe="")}">'
                      f'Sign in with Insider Apps</a></p><p class="muted">or with a Hubs account:</p>')
        else:
            resume = ""
        self.page("Sign in", f"""<div class="login">{flash}<div class="card"><h2>Sign in</h2>{resume}
<form method="post" action="/login"><label>Username<input name="username" autocomplete="username" required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button>Sign in</button></form></div></div>""", code=401 if msg else 200)

    def login(self, f, tenant=None):
        ip = self.client_ip()
        if not self.pub_origin_ok():
            return self.login_page("The form expired. Reload and try again.")
        fail = (lambda m: self.tenant_login_page(tenant, m)) if tenant else self.login_page
        if ip_limited(ip):
            return fail("Too many attempts. Wait 15 minutes.")
        u, pw = f.get("username", "").strip().lower(), f.get("password", "")
        con = self.db()
        r = con.execute("SELECT * FROM admins WHERE username=?", (u,)).fetchone()
        t = core.now()
        if tenant and r and r["tenant"] != tenant["id"]:
            r = None  # a tenant's sign-in page only knows that tenant's admins
        if not r or r["disabled"]:
            core.verify_admin_password(pw, core.DUMMY_HASH)  # same timing as a real check
            con.close()
            ip_limited(ip, count=True)
            return fail("Username not found. Check it and your password.")
        if r["locked_until"] > t:
            con.close()
            return fail("This account is locked after too many wrong passwords. Try again later.")
        if not core.verify_admin_password(pw, r["pw_hash"]):
            with core.tx(con):
                failed = r["failed"] + 1
                con.execute("UPDATE admins SET failed=?, locked_until=? WHERE username=?",
                            (failed, t + LOCK_SECONDS if failed >= LOCK_AFTER else 0, u))
                core.audit(con, f"web:{u}", "admin.login-failed", None, f"ip={ip}")
            con.close()
            ip_limited(ip, count=True)
            return fail("Wrong password.")
        with core.tx(con):
            token, age = self.start_session(con, u, r["role"], "password")
            con.execute("UPDATE admins SET failed=0, locked_until=0 WHERE username=?", (u,))
        con.close()
        self.redirect("/", {"Set-Cookie": self.cookie(token, age)})

    # ------------------------------------------------------------------ views
    def dashboard(self, sess):
        cards = []
        tot = {"online": 0, "sessions": 0, "users": 0, "bytes": 0, "seconds": 0}
        for s in self.scoped_sites(sess):
            st = core.site_stats(s["id"])
            try:
                today = ops.usage_summary(s["id"], 1)
            except HubsError:
                today = {"online": 0, "totals": {"sessions": 0, "users": 0, "seconds": 0, "up_bytes": 0, "down_bytes": 0}}
            tt = today["totals"]
            tot["online"] += today["online"]
            tot["sessions"] += tt["sessions"]
            tot["users"] += tt["users"]
            tot["seconds"] += tt["seconds"]
            tot["bytes"] += tt["up_bytes"] + tt["down_bytes"]
            cards.append(f"""<div class="card"><a class="title" href="/site/{e(s['id'])}"><h2>{e(s['name'])}</h2></a>
<div class="kv"><span>Router (NAS)</span><span>{e(s['nas_ip'])}</span><span>RADIUS</span><span>{e(s['radius_alias'])}</span>
<span>Users</span><span>{e(st['users'])}</span><span>Online now</span><span>{e(st['online'])}</span>
<span>Last auth</span><span>{e(st['last_auth'] or 'never')} {e(st['last_auth_result'] or '')}</span>
<span>Last accounting</span><span>{e(st['last_acct'] or 'never')}</span>
<span>Today</span><span>{tt['sessions']} sessions · {ops.human_bytes(tt['up_bytes'] + tt['down_bytes'])}</span>
<span>Registrations</span><span>{(lambda n: f'<a href="/site/{e(s["id"])}/registrations"><b>{n} waiting</b></a>' if n else 'none waiting')(ops.pending_count(s["id"]))}</span></div>
<p><a class="btn" href="/site/{e(s['id'])}">Manage users</a> <a class="btn alt" href="/site/{e(s['id'])}/online">Online</a>
<a class="btn alt" href="/site/{e(s['id'])}/reports">Reports</a></p></div>""")
        top, reqs = "", ""
        if sess["role"] == "platform":
            top = '<p><a class="btn" href="/sites/new">+ Add site</a></p>'
            con = self.db()
            rows = core.site_requests(con)
            con.close()
            for r in rows:
                pending = r["status"] == "pending"
                msg = ("Waiting for the server to activate it (usually within 2 minutes)." if pending
                       else f"Activation failed: {e(r['error'])}")
                reqs += (f'<div class="card" style="border-top-color:{"#a1a1aa" if pending else "#ED1F27"}"><h2>{e(r["name"])} '
                         f'<span class="tag {"" if pending else "off"}">{e(r["status"])}</span></h2>'
                         f'<div class="kv"><span>Site id</span><span>{e(r["site_id"])}</span><span>Router (NAS)</span><span>{e(r["nas_ip"])}</span>'
                         f'<span>RADIUS</span><span>{e(r["radius_alias"])}</span></div><p class="muted">{msg}</p>'
                         f'<form method="post" action="/sites/requests/{int(r["id"])}/cancel"><input type="hidden" name="csrf" value="{e(sess["csrf"])}">'
                         f'<button class="alt">{"Cancel" if pending else "Dismiss"}</button></form></div>')
        summary = "".join(f'<div class="stat"><b>{v}</b><span>{k}</span></div>' for k, v in [
            ("online now, all sites", tot["online"]), ("sessions today", tot["sessions"]), ("people / devices today", tot["users"]),
            ("time online today", ops.human_secs(tot["seconds"])), ("data today", ops.human_bytes(tot["bytes"]))])
        body = (f'<h1>Sites</h1>{top}<div class="stats">{summary}</div><div class="cards">' + ("".join(cards) or "<p>No sites assigned to you.</p>") + reqs + "</div>")
        self.page("Sites", body, sess)

    def site_page(self, sess, site, flash=""):
        users = core.user_list(site["id"], ("user", "device"))
        popts = ops.plan_list(site["id"])
        csrf = e(sess["csrf"])
        sid = e(site["id"])
        rows = []
        for u in users:
            un = e(u["username"])
            q = urllib.parse.quote(u["username"], safe="")
            toggle = ("disable", "Disable") if u["status"] == "active" else ("enable", "Enable")
            dev = core.is_device(u["username"])
            reset = ("" if dev else f'<form method="post" action="/site/{sid}/user/{q}/reset"><input type="hidden" name="csrf" value="{csrf}"><button class="alt">Reset password</button></form>')
            sel = "".join(f'<option value="{e(p["name"])}"{" selected" if p["name"] == u["plan"] else ""}>{e(p["label"])}</option>' for p in popts)
            planform = (f'<form method="post" action="/site/{sid}/user/{q}/plan"><input type="hidden" name="csrf" value="{csrf}">'
                        f'<select name="plan">{sel}</select> <button class="alt">Set</button></form>')
            who = " ".join(x for x in (u["first_name"], u["middle_name"], u["last_name"]) if x)
            contact = " · ".join(x for x in (u["phone"], u["email"]) if x)
            person = f'<br><span class="muted">{e(who)}{" · " if who and contact else ""}{e(contact)}</span>' if (who or contact) else ""
            edit = "" if dev or u["kind"] != "user" else (
                f'<details><summary class="muted">edit person</summary><form method="post" action="/site/{sid}/user/{q}/person">'
                f'<input type="hidden" name="csrf" value="{csrf}"><input name="first" value="{e(u["first_name"])}" placeholder="first name" size="10">'
                f'<input name="middle" value="{e(u["middle_name"])}" placeholder="middle" size="8"><input name="last" value="{e(u["last_name"])}" placeholder="last name" size="10">'
                f'<input name="phone" value="{e(u["phone"])}" placeholder="phone" size="12"><input name="email" value="{e(u["email"])}" placeholder="email" size="16">'
                f'<button class="alt">Save</button></form></details>')
            rows.append(f"""<tr><td>{un}{' <span class="tag">device</span>' if dev else ''}{person}{edit}</td><td>{planform}</td><td><span class="tag {'off' if u['status'] != 'active' else ''}">{e(u['status'])}</span></td>
<td>{'yes' if u['online'] else '-'}</td><td>{e(u['last_ok'] or '-')}</td><td>{e(u['note'])}</td><td>
<form method="post" action="/site/{sid}/user/{q}/{toggle[0]}"><input type="hidden" name="csrf" value="{csrf}"><button class="alt">{toggle[1]}</button></form>
{reset}
</td></tr>""")
        rsc = (f'<a class="btn alt" href="/site/{sid}/routeros.rsc">Download RouterOS script</a>'
               if sess["role"] == "platform" else "")
        body = f"""{flash}<h1>{e(site['name'])}</h1>{self.tabs(site, "users")}
<p class="muted">Router {e(site['nas_ip'])} → RADIUS {e(site['radius_alias'])} · one device per account ·
<a class="btn alt" href="/site/{sid}/users.csv">Download users (CSV)</a> {rsc}</p>
<div class="card" style="margin-bottom:16px"><form method="post" action="/site/{sid}/user/person"><b>Add person</b><br>
<input type="hidden" name="csrf" value="{csrf}"><input name="first" placeholder="first name" required size="12"><input name="middle" placeholder="middle (optional)" size="12">
<input name="last" placeholder="last name" required size="12"><input name="phone" placeholder="phone, e.g. 0712 345 678" size="18"><input name="email" placeholder="email" type="email" size="22">
<input name="username" placeholder="username (default: first letter + surname)" size="30" pattern="[A-Za-z0-9._-]{{0,64}}">
<select name="plan">{self.plan_options(site['id'])}</select> <input name="note" placeholder="note (optional)">
<label class="muted"><input type="checkbox" name="send" value="1" checked> send the login by SMS / email</label> <button>Add person</button>
<span class="muted">Phone or email is required; either can be used to sign in. A password is generated and shown once.</span></form>
<form method="post" action="/site/{sid}/user/add" style="margin-top:10px"><b>Add plain account</b> (shared / no person)<br>
<input type="hidden" name="csrf" value="{csrf}"><input name="username" placeholder="username" required pattern="[A-Za-z0-9._-]{{1,64}}">
<input name="note" placeholder="note (optional)"> <select name="plan">{self.plan_options(site['id'])}</select> <button class="alt">Add account</button></form>
<form method="post" action="/site/{sid}/user/add" style="margin-top:10px">
<input type="hidden" name="csrf" value="{csrf}"><input name="username" placeholder="MAC, e.g. AA:BB:CC:11:22:33" required
 pattern="[0-9A-Fa-f]{{2}}([:-][0-9A-Fa-f]{{2}}){{5}}|[0-9A-Fa-f]{{4}}[.][0-9A-Fa-f]{{4}}[.][0-9A-Fa-f]{{4}}">
<input name="note" placeholder="device name, e.g. office-printer"> <button>Add device</button>
<span class="muted">Staff device: gets internet automatically, no login page (needs MAC login on the router). Turn off "private Wi-Fi address" on phones.</span></form></div>
<table><tr><th>User</th><th>Plan</th><th>Status</th><th>Online</th><th>Last login</th><th>Note</th><th></th></tr>{''.join(rows) or '<tr><td colspan=7>No users yet.</td></tr>'}</table>"""
        self.page(site["name"], body, sess)

    def site_action(self, sess, site, parts, f):
        sid = site["id"]
        con = self.db()
        actor = f"web:{sess['user']}"
        try:
            if parts == ["user", "person"]:
                u, pw = ops.person_add(sid, first=f.get("first", ""), middle=f.get("middle", ""), last=f.get("last", ""),
                                       phone=f.get("phone", ""), email=f.get("email", ""), username=f.get("username", ""),
                                       plan=f.get("plan") or core.STANDARD_PLAN, note=f.get("note", "").strip())
                with core.tx(con):
                    core.audit(con, actor, "user.add", sid, f"user={u}")
                note = self.deliver(site, u, pw) if f.get("send") == "1" else ""
                self.csrf_value = sess["csrf"]
                return self.site_page(sess, site, self.pw_flash(u, pw, "created", site, note))
            if len(parts) == 3 and parts[0] == "user" and parts[2] == "send":
                u = urllib.parse.unquote(parts[1])
                note = self.deliver(site, u, f.get("pw", "")) if f.get("pw") else " Nothing to send."
                with core.tx(con):
                    core.audit(con, actor, "user.send-login", sid, f"user={u}")
                return self.site_page(sess, site, f'<div class="flash ok">User <b>{e(u)}</b>.{e(note)}</div>')
            if len(parts) == 3 and parts[0] == "user" and parts[2] == "person":
                u = urllib.parse.unquote(parts[1])
                ops.person_update(sid, u, f.get("first", ""), f.get("middle", ""), f.get("last", ""), f.get("phone", ""), f.get("email", ""))
                with core.tx(con):
                    core.audit(con, actor, "user.person", sid, f"user={u}")
                return self.site_page(sess, site, f'<div class="flash ok">Saved details for <b>{e(u)}</b>.</div>')
            if parts == ["user", "add"]:
                u = core.canonical_username(f.get("username", ""))
                pw = core.user_add(sid, u, None, f.get("note", "").strip(), f.get("plan") or core.STANDARD_PLAN)
                with core.tx(con):
                    core.audit(con, actor, "device.add" if core.is_device(u) else "user.add", sid, f"user={u}")
                if core.is_device(u):
                    return self.site_page(sess, site, f'<div class="flash ok">Device <b>{e(u)}</b> added. It signs in automatically by MAC.</div>')
                return self.site_page(sess, site, self.pw_flash(u, pw, "created"))
            if len(parts) == 3 and parts[0] == "registrations" and parts[2] in ("approve", "reject"):
                try:
                    rid = int(parts[1])
                except ValueError:
                    raise HubsError("bad request id") from None
                if parts[2] == "approve":
                    u, pw = ops.approve(sid, rid, f.get("username", ""), f.get("plan") or core.STANDARD_PLAN, actor)
                    with core.tx(con):
                        core.audit(con, actor, "registration.approve", sid, f"id={rid} user={u} plan={f.get('plan')}")
                    note = self.deliver(site, u, pw)
                    return self.registrations_page(sess, site, f'<div class="flash ok">Approved: <b>{e(u)}</b>. The guest\'s page now shows '
                                                   f'the login once.{e(note)} If you hand it over yourself, the password is <span class="pw">{e(pw)}</span></div>')
                ops.reject(sid, rid, f.get("reason", ""), actor)
                with core.tx(con):
                    core.audit(con, actor, "registration.reject", sid, f"id={rid}")
                return self.registrations_page(sess, site, '<div class="flash ok">Request rejected.</div>')
            if parts == ["branding", "save"]:
                logo = self.files.get("logo")
                hotspot.save_branding(sid, {k: f.get(k, "") for k in ("title", "welcome", "footer", "primary", "accent", "router_host")} |
                                      {k: f.get(k, "0") for k in ("register", "password", "codes")},
                                      logo=logo, remove_logo=f.get("remove_logo") == "1")
                with core.tx(con):
                    core.audit(con, actor, "branding.save", sid, "logo" if logo else "")
                return self.branding_page(sess, site, '<div class="flash ok">Saved. Re-run the install commands below on the router to update its login page.</div>')
            if parts == ["plans", "save"]:
                data_mb = int(float(f.get("data_amount") or 0) * (1024 if f.get("data_unit") == "GB" else 1)) if (f.get("data_amount") or "").replace(".", "", 1).isdigit() else 0
                name = ops.plan_save(sid, f.get("name", ""), f.get("label", ""), f.get("rate", ""),
                                     f.get("daily_minutes") or 0, f.get("validity_hours") or 0, data_mb, f.get("price") or 0,
                                     f.get("devices") or 1, f.get("window_days", ""), f.get("window_from", ""), f.get("window_to", ""),
                                     f.get("burst", ""), f.get("data_period", "total"))
                with core.tx(con):
                    core.audit(con, actor, "plan.save", sid, f"plan={name}")
                return self.plans_page(sess, site, f'<div class="flash ok">Plan <b>{e(name)}</b> saved. It applies at each user\'s next login.</div>')
            if len(parts) == 3 and parts[0] == "plans" and parts[2] == "delete":
                ops.plan_delete(sid, parts[1])
                with core.tx(con):
                    core.audit(con, actor, "plan.delete", sid, f"plan={parts[1]}")
                return self.plans_page(sess, site, '<div class="flash ok">Plan deleted.</div>')
            if parts == ["vouchers", "make"]:
                batch, codes = ops.voucher_batch(sid, f.get("plan", ""), f.get("count") or 0, f.get("note", "").strip())
                with core.tx(con):
                    core.audit(con, actor, "voucher.batch", sid, f"batch={batch} plan={f.get('plan')} count={len(codes)}")
                return self.redirect(f"/site/{urllib.parse.quote(sid)}/vouchers/{urllib.parse.quote(batch)}")
            if len(parts) == 3 and parts[0] == "vouchers" and parts[2] == "disable":
                n = ops.voucher_batch_disable(sid, urllib.parse.unquote(parts[1]))
                with core.tx(con):
                    core.audit(con, actor, "voucher.disable-unused", sid, f"batch={parts[1]} codes={n}")
                return self.vouchers_page(sess, site, f'<div class="flash ok">{n} unused code(s) disabled.</div>')
            if len(parts) == 3 and parts[0] == "user":
                u = core.canonical_username(urllib.parse.unquote(parts[1]))
                core.validate_username(u)
                act = parts[2]
                back = "/online" if f.get("back") == "online" else ""
                if act == "plan":
                    core.user_set_plan(sid, u, f.get("plan", ""))
                    with core.tx(con):
                        core.audit(con, actor, "user.plan", sid, f"user={u} plan={f.get('plan')}")
                    return self.redirect(f"/site/{urllib.parse.quote(sid)}{back}")
                if act in ("kick", "suspend"):
                    if act == "suspend":
                        core.user_set_status(sid, u, "disabled")
                    n = ops.request_kick(sid, u, actor)
                    with core.tx(con):
                        core.audit(con, actor, f"user.{act}", sid, f"user={u} sessions={n}")
                    msg = ("suspended and " if act == "suspend" else "") + (
                        f"{n} session(s) will be disconnected within 2 minutes." if n else "not online.")
                    return self.online_page(sess, site, f'<div class="flash ok"><b>{e(u)}</b> {msg}</div>')
                if act in ("disable", "enable"):
                    core.user_set_status(sid, u, "disabled" if act == "disable" else "active")
                    n = ops.request_kick(sid, u, actor) if act == "disable" else 0  # disabled = off the network too
                    with core.tx(con):
                        core.audit(con, actor, f"user.{act}", sid, f"user={u}" + (f" sessions={n}" if n else ""))
                    return self.redirect(f"/site/{urllib.parse.quote(sid)}")
                if act == "reset" and not core.is_device(u):
                    pw = core.user_reset(sid, u)
                    with core.tx(con):
                        core.audit(con, actor, "user.reset", sid, f"user={u}")
                    self.csrf_value = sess["csrf"]
                    return self.site_page(sess, site, self.pw_flash(u, pw, "reset", site))
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        finally:
            con.close()

    def deliver(self, site, username, pw) -> str:
        """Send the login to the person's phone/email when delivery is configured. Returns a sentence for the flash."""
        try:
            con = core.site_db(site["id"])
            r = con.execute("SELECT phone, email FROM hubs_users WHERE username=?", (username,)).fetchone()
            con.close()
            if not r or not (r["phone"] or r["email"]):
                return ""
            if not any(notify.configured().values()):
                return " (SMS / email is not set up, so nothing was sent.)"
            b = hotspot.branding(site["id"])
            display = b["title"] or b["tenant_name"] or site["name"]
            url = f"https://{PUBLIC_HOSTS and sorted(PUBLIC_HOSTS)[0] or 'hubs.insider.co.tz'}/{b['slug'] or 'p/' + site['id']}/password"
            sent = notify.send_credentials(dict(r), display, username, pw, url)
            return f" Login sent by {' and '.join(sent)}." if sent else " (No SMS / email channel is set up for this person's contacts.)"
        except HubsError as ex:
            return f" Could not send the login: {ex}."

    def pw_flash(self, u, pw, what, site=None, extra=""):
        send = ""
        if site is not None and not extra:
            con = core.site_db(site["id"])
            r = con.execute("SELECT phone, email FROM hubs_users WHERE username=?", (u,)).fetchone()
            con.close()
            if r and (r["phone"] or r["email"]) and any(notify.configured().values()):
                send = (f'<form method="post" action="/site/{e(site["id"])}/user/{urllib.parse.quote(u, safe="")}/send" style="display:inline">'
                        f'<input type="hidden" name="csrf" value="{e(self.csrf_value)}"><input type="hidden" name="pw" value="{e(pw)}">'
                        f'<button class="alt">Send to {e(" / ".join(x for x in (r["phone"], r["email"]) if x))}</button></form>')
        return (f'<div class="flash ok">User <b>{e(u)}</b> {what}. Password (shown once, give it privately): '
                f'<span class="pw">{e(pw)}</span>{e(extra)} {send}</div>')

    # ------------------------------------------------------------------ add site (platform)
    def new_site_page(self, sess, flash="", v=None):
        v = v or {}
        con = self.db()
        alias = v.get("radius_alias") or core.next_free_alias(con)
        cidr = core.settings(con)["vpn_cidr"]
        tenant_opts = '<option value="">New tenant</option>' + "".join(
            f'<option value="{e(t["id"])}"{" selected" if v.get("tenant_id") == t["id"] else ""}>{e(t["display_name"] or t["name"])} (/{e(t["slug"])})</option>'
            for t in con.execute("SELECT * FROM tenants ORDER BY name"))
        con.close()
        fld = lambda n, label, ph="", val="", req=True, hint="": (
            f'<label style="display:block;margin:10px 0"><b>{label}</b><br><input name="{n}" value="{e(v.get(n, val))}" '
            f'placeholder="{e(ph)}" {"required" if req else ""} style="width:100%;max-width:420px">'
            f'<br><span class="muted">{hint}</span></label>')
        body = f"""{flash}<h1>Add site</h1><div class="card"><form method="post" action="/sites/new">
<input type="hidden" name="csrf" value="{e(sess['csrf'])}">
{fld("name", "Display name", "Client Name")}
{fld("site_id", "Site id", "client-name", hint="Permanent. 3-32 lowercase letters, digits, dashes.")}
<label style="display:block;margin:10px 0"><b>Tenant</b><br><select name="tenant_id" style="max-width:420px">{tenant_opts}</select>
<br><span class="muted">Add this site to an existing tenant, or create a new one with the address below.</span></label>
{fld("slug", "Portal address for a new tenant", "client-name", req=False, hint="hubs.insider.co.tz/<address>. Leave blank to use the site id. Ignored when you pick an existing tenant.")}
{fld("tenant_name", "Tenant display name (new tenant)", "", req=False, hint="Defaults to the site's display name.")}
{fld("nas_ip", "Router VPN address (NAS)", "10.8.0.14", hint=f"The router's WireGuard client address in {e(cidr)} (create it in WireGuard VPN first). Checked against live VPN peers on activation.")}
{fld("radius_alias", "Hubs RADIUS address for this site", "", alias, hint="Suggested next free address. Must not be a VPN client address.")}
{fld("hotspot_profile", "Router HotSpot server profile", "hsprof1", "hsprof1", hint="From /ip hotspot profile print")}
{fld("wg_iface", "Router WireGuard interface", "wireguard1", "wireguard1")}
{fld("admin_peers", "Admin VPN addresses allowed to WinBox (optional)", "10.8.0.4", req=False, hint="Comma separated")}
<button>Request site</button> <a class="btn alt" href="/">Cancel</a>
<p class="muted">The server activates the site (secret, RADIUS container, VPN rule) within about 2 minutes;
the router script is then available on the site page.</p></form></div>"""
        self.page("Add site", body, sess)

    def sites_action(self, sess, parts, f):
        con = self.db()
        actor = f"web:{sess['user']}"
        try:
            if parts == ["sites", "new"]:
                try:
                    core.request_site(con, site_id=f.get("site_id", ""), name=f.get("name", ""), nas_ip=f.get("nas_ip", "").strip(),
                                      alias=f.get("radius_alias", "").strip(), hotspot_profile=f.get("hotspot_profile", "").strip(),
                                      wg_iface=f.get("wg_iface", "").strip(), admin_peers=f.get("admin_peers", ""), actor=actor,
                                      tenant_id=f.get("tenant_id", ""), tenant_name=f.get("tenant_name", ""), slug=f.get("slug", ""))
                except HubsError as ex:
                    return self.new_site_page(sess, f'<div class="flash">{e(ex)}</div>', f)
                return self.redirect("/")
            if len(parts) == 4 and parts[1] == "requests" and parts[3] == "cancel" and parts[2].isdigit():
                core.cancel_site_request(con, int(parts[2]), actor)
                return self.redirect("/")
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        finally:
            con.close()

    # ------------------------------------------------------------------ bulk import
    def import_page(self, sess, site, flash="", csv_text="", confirm=False, summary=""):
        sid = e(site["id"])
        csrf = e(sess["csrf"])
        if confirm:
            form = f"""<div class="flash ok">{summary}</div><form method="post" action="/site/{sid}/import">
<input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="step" value="commit">
<textarea name="csv" readonly rows="10" style="width:100%;font-family:monospace">{e(csv_text)}</textarea>
<p><button>Import now</button> <a class="btn alt" href="/site/{sid}/import">Change file</a></p></form>"""
        else:
            form = f"""<form method="post" action="/site/{sid}/import" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="step" value="preview">
<p><b>Upload a CSV file</b> <input type="file" name="file" accept=".csv,text/csv"></p>
<p><b>or paste it</b><br><textarea name="csv" rows="10" style="width:100%;font-family:monospace"
 placeholder="username,password,note&#10;alice,,Room 12&#10;bob,Sunrise2026,Reception">{e(csv_text)}</textarea></p>
<p><button>Check file</button> <a class="btn alt" href="/site/{sid}">Back</a></p></form>"""
        body = f"""{flash}<h1>Bulk import · {e(site['name'])}</h1>{self.tabs(site, "import")}<div class="card">
<p><a class="btn alt" href="/site/{sid}/users.csv">Download template with all current users</a></p>
<p class="muted">Columns: <code>username,password,plan,status,note</code> with a header row. <b>New usernames are added;
existing ones are updated</b> (plan, status active/disabled, note). Password: leave empty to keep the current one
(new users get a generated one), fill it in to set or change it. Staff devices: put the MAC as username (or use
<code>mac,note</code>). Plans: see the Plans tab. Nothing is imported until you confirm, and nothing at all if any row
is wrong. Generated passwords are shown once.</p>{form}</div>"""
        self.page("Bulk import", body, sess)

    def import_action(self, sess, site, f):
        text = next((x for x in self.multi.get("file", []) if x.strip()), "") or f.get("csv", "")
        if not text.strip():
            return self.import_page(sess, site, '<div class="flash">Choose a file or paste CSV text.</div>')
        try:
            rows = core.parse_import_csv(site["id"], text)
        except HubsError as ex:
            return self.import_page(sess, site, f'<div class="flash" style="white-space:pre-wrap">{e(ex)}</div>', text)
        adds = sum(1 for r in rows if r["action"] == "add")
        gen = sum(1 for r in rows if r["action"] == "add" and not r["password"] and not core.is_device(r["username"]))
        if f.get("step") != "commit":
            return self.import_page(sess, site, csv_text=text, confirm=True,
                                    summary=f"{len(rows)} valid row(s): <b>{adds} new</b>, <b>{len(rows) - adds} update(s)</b> of existing users, "
                                            f"{gen} password(s) to generate. Check and confirm.")
        generated = core.import_users(site["id"], rows)
        con = self.db()
        with core.tx(con):
            core.audit(con, f"web:{sess['user']}", "user.import", site["id"], f"rows={len(rows)} generated={len(generated)}")
        con.close()
        out = ""
        if generated:
            lines = "username,password\n" + "".join(f"{u},{p}\n" for u, p in generated)
            out = (f'<p><b>Generated passwords (shown once; copy them now and hand them over privately):</b></p>'
                   f'<textarea readonly rows="{min(20, len(generated) + 2)}" style="width:100%;font-family:monospace">{e(lines)}</textarea>')
        flash = f'<div class="flash ok">Imported {adds} new and updated {len(rows) - adds} existing user(s).{out}</div>'
        return self.site_page(sess, site, flash)

    # ------------------------------------------------------------------ admins (platform)
    def site_checks(self, name, selected):
        con = self.db()
        rows = core.sites(con)
        con.close()
        return " ".join(f'<label style="margin-right:10px"><input type="checkbox" name="{name}" value="{e(s["id"])}"'
                        f'{" checked" if s["id"] in selected else ""}> {e(s["name"])}</label>' for s in rows) or "<i>no sites yet</i>"

    def admins_page(self, sess, flash=""):
        con = self.db()
        admins = con.execute("SELECT username, role, sites, disabled, tenant FROM admins ORDER BY role, username").fetchall()
        trows = con.execute("SELECT id, name, display_name FROM tenants ORDER BY name").fetchall()
        con.close()
        def role_opts(a=None):
            cur = "platform" if a and a["role"] == "platform" else (f"tenant:{a['tenant']}" if a and a["tenant"] else "site")
            opts = [("site", "Site admin (chosen sites)")] + [(f"tenant:{t['id']}", f"Tenant admin: {t['display_name'] or t['name']} (all its sites)") for t in trows] + \
                   [("platform", "Platform admin (everything)")]
            return "".join(f'<option value="{e(v)}"{" selected" if v == cur else ""}>{e(l)}</option>' for v, l in opts)
        csrf = e(sess["csrf"])
        rows = []
        for a in admins:
            un, q = e(a["username"]), urllib.parse.quote(a["username"], safe="")
            mine = [x for x in a["sites"].split(",") if x]
            toggle = ("enable", "Enable") if a["disabled"] else ("disable", "Disable")
            rows.append(f"""<tr><td><b>{un}</b>{' <span class="tag off">disabled</span>' if a['disabled'] else ''}</td><td>
<form method="post" action="/admins/{q}/update"><input type="hidden" name="csrf" value="{csrf}">
<select name="role">{role_opts(a)}</select><br>
<span class="muted">Sites (site admins only):</span> {self.site_checks('sites', mine)}<br><button class="alt">Save</button></form></td><td>
<form method="post" action="/admins/{q}/{toggle[0]}"><input type="hidden" name="csrf" value="{csrf}"><button class="alt">{toggle[1]}</button></form>
<form method="post" action="/admins/{q}/reset"><input type="hidden" name="csrf" value="{csrf}"><button class="alt">Reset password</button></form>
</td></tr>""")
        body = f"""{flash}<h1>Admins</h1>
<div class="card" style="margin-bottom:16px"><h2>Add admin</h2><form method="post" action="/admins/new">
<input type="hidden" name="csrf" value="{csrf}"><input name="username" placeholder="username" required pattern="[a-z0-9._-]{{3,32}}">
<select name="role">{role_opts()}</select>
<p><span class="muted">Sites they manage (site admins only):</span> {self.site_checks('sites', [])}</p><button>Add admin</button>
<p class="muted">Use the same username as in Insider Apps and grant them the Hubs app there: they then sign in once, through
the portal. A Hubs password is also generated (shown once) as a fallback login.</p></form></div>
<table><tr><th>Admin</th><th>Role and sites</th><th></th></tr>{''.join(rows)}</table>"""
        self.page("Admins", body, sess)

    def admins_action(self, sess, parts, f):
        con = self.db()
        actor = f"web:{sess['user']}"
        try:
            if parts == ["admins", "new"]:
                pw = core.admin_create(con, f.get("username", ""), f.get("role", "site"), self.multi.get("sites", []), actor)
                u = f.get("username", "").strip().lower()
                return self.admins_page(sess, f'<div class="flash ok">Admin <b>{e(u)}</b> added. Fallback password (shown once): '
                                              f'<span class="pw">{e(pw)}</span></div>')
            if len(parts) == 3:
                u, act = urllib.parse.unquote(parts[1]), parts[2]
                if act == "update":
                    core.admin_update(con, u, f.get("role", "site"), self.multi.get("sites", []), actor)
                    return self.admins_page(sess, f'<div class="flash ok">Saved <b>{e(u)}</b>. Their next page load uses the new access.</div>')
                if act in ("disable", "enable"):
                    core.admin_set_disabled(con, u, act == "disable", actor)
                    return self.redirect("/admins")
                if act == "reset":
                    pw = core.admin_reset_password(con, u, actor)
                    return self.admins_page(sess, f'<div class="flash ok">New password for <b>{e(u)}</b> (shown once): '
                                                  f'<span class="pw">{e(pw)}</span></div>')
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        except HubsError as ex:
            return self.admins_page(sess, f'<div class="flash">{e(ex)}</div>')
        finally:
            con.close()

    # ------------------------------------------------------------------ site tabs: online, plans, vouchers, reports
    def tabs(self, site, on):
        sid = e(site["id"])
        n = ops.pending_count(site["id"])
        items = [("users", "Users", ""), ("online", "Online now", "/online"),
                 ("registrations", f"Registrations ({n})" if n else "Registrations", "/registrations"),
                 ("plans", "Plans", "/plans"), ("vouchers", "Vouchers", "/vouchers"), ("reports", "Reports", "/reports"), ("browsing", "Browsing", "/browsing"), ("policy", "Policy", "/policy"),
                 ("import", "Bulk import", "/import"), ("branding", "Login page", "/branding")]
        return '<nav class="tabs">' + "".join(
            f'<a class="{"on" if k == on else ""}" href="/site/{sid}{path}">{label}</a>' for k, label, path in items) + "</nav>"

    @staticmethod
    def days(qs):
        try:
            return max(1, min(366, int(qs.get("days", "7"))))
        except ValueError:
            return 7

    def csv_download(self, sess, site, action, text, filename):
        con = self.db()
        with core.tx(con):
            core.audit(con, f"web:{sess['user']}", action, site["id"])
        con.close()
        self.send(200, "﻿" + text, "text/csv; charset=utf-8", {"Content-Disposition": f'attachment; filename="{filename}"'})

    def plan_options(self, site_id, selected=""):
        return "".join(f'<option value="{e(p["name"])}"{" selected" if p["name"] == selected else ""}>{e(p["label"])}</option>'
                       for p in ops.plan_list(site_id))

    def online_page(self, sess, site, flash=""):
        sid, csrf = e(site["id"]), e(sess["csrf"])
        rows = []
        for r in ops.online(site["id"]):
            q = urllib.parse.quote(r["username"], safe="")
            kind = f' <span class="tag">{e(r["kind"])}</span>' if r["kind"] in ("device", "voucher") else ""
            status = '' if r["status"] != "disabled" else ' <span class="tag off">suspended</span>'
            rows.append(f"""<tr><td><b>{e(r['username'])}</b>{kind}{status}<br><span class="muted">{e(r['note'])}</span></td>
<td>{e(r['mac'])}<br><span class="muted">{e(r['ip'])}</span></td><td>{e(r['plan'])}</td>
<td class="num">{ops.human_secs(r['seconds'])}</td><td class="num">{ops.human_bytes(r['down_bytes'])}</td><td class="num">{ops.human_bytes(r['up_bytes'])}</td>
<td><form method="post" action="/site/{sid}/user/{q}/kick"><input type="hidden" name="csrf" value="{csrf}"><button class="alt">Disconnect</button></form>
<form method="post" action="/site/{sid}/user/{q}/suspend"><input type="hidden" name="csrf" value="{csrf}"><button>Suspend</button></form></td></tr>""")
        body = f"""{flash}<h1>{e(site['name'])}</h1>{self.tabs(site, "online")}
<p class="muted">Devices online now (from the router's accounting, updated every few minutes). <b>Disconnect</b> ends the
session (they can log in again); <b>Suspend</b> also disables the account. Re-enable on the Users tab.</p>
<table><tr><th>User</th><th>Device (MAC / IP)</th><th>Plan</th><th class="num">Time</th><th class="num">Down</th><th class="num">Up</th><th></th></tr>
{''.join(rows) or '<tr><td colspan=7>Nobody online.</td></tr>'}</table>"""
        self.page(f"{site['name']} · online", body, sess)

    def plans_page(self, sess, site, flash=""):
        sid, csrf = e(site["id"]), e(sess["csrf"])
        rows = []
        for pl in ops.plan_list(site["id"]):
            n = e(pl["name"])
            dele = ("" if pl["name"] == core.STANDARD_PLAN or pl["users"] else
                    f'<form method="post" action="/site/{sid}/plans/{n}/delete"><input type="hidden" name="csrf" value="{csrf}"><button class="alt">Delete</button></form>')
            rows.append(f"""<tr><td><b>{e(pl['label'])}</b><br><span class="muted">{n}</span></td><td>{e(ops.plan_describe(pl))}</td>
<td class="num">{pl['users']}</td><td>{dele}</td></tr>""")
        need = sorted({int(pl.get("devices") or 1) for pl in ops.plan_list(site["id"])} - {1})
        prof = hotspot_prof = ""
        if need:
            base = core.get_site(core.control(), site["id"])["user_profile"]
            cmds = "\n".join(f'/ip hotspot user profile add name={base}-d{n} shared-users={n} comment="hubs: {n} devices"' for n in need)
            prof = (f'<p class="muted">Plans with more than one device need these router profiles (run once on the router; the base profile must already exist):</p>'
                    f'<textarea readonly rows="{len(need) + 1}" class="code">{e(cmds)}</textarea>')
        body = f"""{flash}<h1>{e(site['name'])}</h1>{self.tabs(site, "plans")}
<table class="mb"><tr><th>Plan</th><th>Limits</th><th class="num">Accounts</th><th></th></tr>{''.join(rows)}</table>
<div class="card"><h2>Add or change a plan</h2>
<form method="post" action="/site/{sid}/plans/save"><input type="hidden" name="csrf" value="{csrf}">
<p class="row"><input name="name" placeholder="id, e.g. guest-30m" required>
<input name="label" placeholder="name, e.g. Guest 30 min">
<input name="price" type="number" min="0" placeholder="price (optional)"></p>
<p class="row"><input name="rate" placeholder="speed up/down, e.g. 512k/512k" pattern="[0-9]{{1,6}}[kM]/[0-9]{{1,6}}[kM]">
<input name="burst" placeholder="burst speed, e.g. 2M/2M" pattern="[0-9]{{1,6}}[kM]/[0-9]{{1,6}}[kM]">
<input name="devices" type="number" min="1" max="10" value="1" title="devices at the same time"> devices at once</p>
<p class="row"><input name="daily_minutes" type="number" min="0" max="1440" placeholder="minutes per day (0 = no limit)">
<input name="validity_hours" type="number" min="0" max="8760" placeholder="valid hours after first login (0 = no expiry)">
<input name="data_amount" type="number" min="0" step="any" placeholder="total data (0 = no cap)"><select name="data_unit"><option>MB</option><option>GB</option></select>
<select name="data_period"><option value="total">in total</option><option value="daily">per day</option><option value="weekly">per week</option><option value="monthly">per month</option></select></p>
<p class="row">Allowed hours <input name="window_from" type="time"> to <input name="window_to" type="time">
<select name="window_days"><option value="">every day</option><option value="Wk">Mon-Fri</option><option value="Wd">weekends</option></select> <span class="muted">(leave empty for any time)</span></p>
<button>Save plan</button></form>
<p class="muted">Same id = change that plan. Speed is upload/download (k = kbit/s, M = Mbit/s); a burst lets a connection go faster for a few seconds.
Minutes per day reset at midnight. "Valid hours" counts from the first login (24 = a day pass). Data is counted per day, week (from Sunday), month, or in total since the account was created (a voucher = its own bundle); it renews
automatically at local midnight / Sunday / the 1st, and a user over the cap is disconnected within about two minutes. Allowed hours are local time and must not cross midnight.
Changes apply from each user's next login.</p>{prof}</div>"""
        self.page(f"{site['name']} · plans", body, sess)

    def vouchers_page(self, sess, site, flash=""):
        sid, csrf = e(site["id"]), e(sess["csrf"])
        rows = []
        for b in ops.voucher_batches(site["id"]):
            bq = urllib.parse.quote(b["batch"], safe="")
            rows.append(f"""<tr><td><a href="/site/{sid}/vouchers/{bq}"><b>{e(b['batch'])}</b></a><br><span class="muted">{e(b['note'])}</span></td>
<td>{e(b['plan'])}</td><td class="num">{b['total']}</td><td class="num">{b['used']}</td><td class="num">{b['disabled']}</td><td class="num">{f"{b['used'] * b['price']:,} / {b['total'] * b['price']:,}" if b['price'] else ""}</td>
<td><a class="btn alt" href="/site/{sid}/vouchers/{bq}">Print</a>
<form method="post" action="/site/{sid}/vouchers/{bq}/disable"><input type="hidden" name="csrf" value="{csrf}"><button class="alt">Disable unused</button></form></td></tr>""")
        body = f"""{flash}<h1>{e(site['name'])}</h1>{self.tabs(site, "vouchers")}
<div class="card mb"><h2>Make voucher codes</h2>
<form method="post" action="/site/{sid}/vouchers/make" class="row"><input type="hidden" name="csrf" value="{csrf}">
<select name="plan">{self.plan_options(site['id'])}</select>
<input name="count" type="number" min="1" max="500" value="20" required>
<input name="note" placeholder="note, e.g. reception December"><button>Make codes</button></form>
<p class="muted">Each code works on one device at a time and follows its plan (e.g. a plan with 24 valid hours = a day
pass from the first login). On the login page the code is typed as both username and password.</p></div>
<table><tr><th>Batch</th><th>Plan</th><th class="num">Codes</th><th class="num">Used</th><th class="num">Disabled</th><th class="num">Value used / total</th><th></th></tr>
{''.join(rows) or '<tr><td colspan=6>No vouchers yet.</td></tr>'}</table>"""
        self.page(f"{site['name']} · vouchers", body, sess)

    def voucher_print(self, sess, site, batch):
        codes = ops.voucher_codes(site["id"], batch)
        if not codes:
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        plans = {p["name"]: p for p in ops.plan_list(site["id"])}
        con = self.db()
        with core.tx(con):
            core.audit(con, f"web:{sess['user']}", "voucher.view", site["id"], f"batch={batch}")
        con.close()
        host = hotspot.branding(site["id"])["router_host"]
        cards = "".join(
            f'<div class="voucher"><span>{e(site["name"])} Wi-Fi</span>'
            f'<div class="qr">{qr.svg("http://" + host + "/login?code=" + c["code"], label="Scan to sign in")}</div>'
            f'<b>{e(c["code"])}</b>'
            f'<span>{e(plans.get(c["plan"], {}).get("label", c["plan"]))}{" · USED" if c["first_use"] else ""}'
            f'{" · DISABLED" if c["status"] == "disabled" else ""}</span></div>' for c in codes)
        body = f"""<div class="noprint"><h1>{e(site['name'])} · vouchers {e(batch)}</h1>
<p><a class="btn alt" href="/site/{e(site['id'])}/vouchers">Back</a> <span class="muted">Use your browser's Print (Ctrl+P) to print or save as PDF.</span></p></div>
<div class="vgrid">{cards}</div>"""
        self.page(f"Vouchers {batch}", body, sess)

    def reports_page(self, sess, site, qs):
        sid = e(site["id"])
        days, start, end = self.days(qs), qs.get("start", ""), qs.get("end", "")
        r = ops.usage_summary(site["id"], days, start, end)
        t, a, lg = r["totals"], r["accounts"], r["logins"]
        period = f"{start or '…'} to {end or 'today'}" if (start or end) else f"last {days} day(s)"
        q = urllib.parse.urlencode({k: v for k, v in (("days", days), ("start", start), ("end", end)) if v})
        stats = "".join(f'<div class="stat"><b>{v}</b><span>{k}</span></div>' for k, v in [
            ("online now", r["online"]), ("sessions", t["sessions"]), ("people / devices", t["users"]),
            ("time online", ops.human_secs(t["seconds"])), ("downloaded", ops.human_bytes(t["down_bytes"])),
            ("uploaded", ops.human_bytes(t["up_bytes"])), ("logins ok / refused", f"{lg['accepted'] or 0} / {lg['rejected'] or 0}"),
            ("accounts", f"{a['users'] or 0} users · {a['devices'] or 0} devices · {a['vouchers'] or 0} codes")])
        daily = "".join(f"<tr><td>{e(d['day'])}</td><td class='num'>{d['sessions']}</td><td class='num'>{d['users']}</td>"
                        f"<td class='num'>{ops.human_secs(d['seconds'])}</td><td class='num'>{ops.human_bytes(d['bytes'])}</td></tr>" for d in r["daily"])
        top = "".join(f"<tr><td>{e(u['username'])}</td><td class='num'>{u['sessions']}</td><td class='num'>{ops.human_secs(u['seconds'])}</td>"
                      f"<td class='num'>{ops.human_bytes(u['bytes'])}</td></tr>" for u in r["top"])
        body = f"""<h1>{e(site['name'])}</h1>{self.tabs(site, "reports")}
<form method="get" action="/site/{sid}/reports" class="row mb">
<select name="days">{''.join(f'<option value="{d}"{" selected" if d == days and not (start or end) else ""}>Last {d} days</option>' for d in (1, 7, 30, 90))}</select>
<button class="alt">Show</button> <span class="muted">or from</span> <input type="date" name="start" value="{e(start)}">
<span class="muted">to</span> <input type="date" name="end" value="{e(end)}"> <button class="alt">Show period</button>
<a class="btn" href="/site/{sid}/sessions.csv?{e(q)}">Download sessions (CSV)</a></form>
<p class="muted">Period: {e(period)}. Times are Dar es Salaam time.</p>
<div class="stats">{stats}</div>
<h2>Per day</h2><table class="mb"><tr><th>Day</th><th class="num">Sessions</th><th class="num">Users</th><th class="num">Time</th><th class="num">Data</th></tr>
{daily or '<tr><td colspan=5>No sessions in this period.</td></tr>'}</table>
<h2>Top users by data</h2><table><tr><th>User</th><th class="num">Sessions</th><th class="num">Time</th><th class="num">Data</th></tr>
{top or '<tr><td colspan=4>No sessions in this period.</td></tr>'}</table>"""
        self.page(f"{site['name']} · reports", body, sess)

    def registrations_page(self, sess, site, flash=""):
        sid, csrf = e(site["id"]), e(sess["csrf"])
        popts = self.plan_options(site["id"])
        rows = []
        for r in ops.registrations(site["id"], "pending"):
            rows.append(f"""<tr><td><b>{e(r['name'])}</b><br><span class="muted">{e(r['phone'])}{' · ' if r['phone'] and r['email'] else ''}{e(r['email'])}</span></td>
<td>{e(r['note']) or '-'}<br><span class="muted">{e(r['mac'])}</span></td><td>{fmt_ts(r['created_at'])}</td><td>
<form method="post" action="/site/{sid}/registrations/{int(r['id'])}/approve" class="row"><input type="hidden" name="csrf" value="{csrf}">
<input name="username" placeholder="{e(identity.suggest_username(r['first_name'], r['last_name']))}" size="12" title="leave blank to use the suggestion (a number is added if taken)"><select name="plan">{popts}</select><button>Approve</button></form>
<form method="post" action="/site/{sid}/registrations/{int(r['id'])}/reject" class="row"><input type="hidden" name="csrf" value="{csrf}">
<input name="reason" placeholder="reason (optional, shown to guest)" size="22"><button class="alt">Reject</button></form></td></tr>""")
        done = "".join(f"<tr><td>{e(r['name'])}<br><span class='muted'>{e(r['phone'])}</span></td><td>{e(r['status'])}</td>"
                       f"<td>{e(r['username']) or '-'}</td><td>{e(r['decided_by'])}<br><span class='muted'>{fmt_ts(r['decided_at'])}</span></td></tr>"
                       for r in ops.registrations(site["id"], None, 50))
        body = f"""{flash}<h1>{e(site['name'])}</h1>{self.tabs(site, "registrations")}
<p class="muted">Guests ask for access on the public page <code>https://hubs.insider.co.tz/p/{sid}/register</code> (linked from the
Wi-Fi login page). Approve creates the account on the chosen plan; the guest's waiting page then shows the login once.
Requests and their names/phones are deleted 90 days after a decision.</p>
<table class="mb"><tr><th>Name / phone</th><th>Note / device</th><th>Asked</th><th></th></tr>{''.join(rows) or '<tr><td colspan=4>No pending requests.</td></tr>'}</table>
<h2>Recent decisions</h2><table><tr><th>Name / phone</th><th>Status</th><th>Username</th><th>By</th></tr>{done or '<tr><td colspan=4>None yet.</td></tr>'}</table>"""
        self.page(f"{site['name']} · registrations", body, sess)

    def branding_page(self, sess, site, flash=""):
        sid, csrf = e(site["id"]), e(sess["csrf"])
        b = hotspot.branding(site["id"])
        lf = hotspot.logo_file(b)
        logo = (f'<p><img src="/p/{sid}/hotspot/{e(lf[0])}" alt="logo" class="logo-prev"></p>'
                f'<label><input type="checkbox" name="remove_logo" value="1"> remove logo</label>') if lf else '<p class="muted">No logo yet.</p>'
        chk = lambda k, label: f'<label><input type="checkbox" name="{k}" value="1"{" checked" if b[k] == "1" else ""}> {label}</label><br>'
        body = f"""{flash}<h1>{e(site['name'])}</h1>{self.tabs(site, "branding")}
<div class="card mb"><h2>Branding</h2>
<form method="post" action="/site/{sid}/branding/save" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{csrf}">
{logo}<p><b>Logo</b> (PNG, JPEG or SVG, max 150 KB) <input type="file" name="logo" accept="image/png,image/jpeg,image/svg+xml"></p>
<p class="row"><input name="title" value="{e(b['title'])}" placeholder="title (default: site name)" size="30">
<input name="welcome" value="{e(b['welcome'])}" placeholder="welcome text" size="40"></p>
<p class="row">Main colour <input type="color" name="primary" value="{e(b['primary'])}"> Button colour <input type="color" name="accent" value="{e(b['accent'])}">
<input name="footer" value="{e(b['footer'])}" placeholder="footer" size="30">
<label class="muted">Router address (for voucher QR codes) <input name="router_host" value="{e(b['router_host'])}" size="16"></label></p>
<p>{chk('codes', 'Show "Have a code?" box (vouchers)')}{chk('register', 'Show "Register" link (self-registration with approval)')}{chk('password', 'Show "Change password" link')}</p>
<button>Save</button> <a class="btn alt" href="/p/{sid}/register">Open the public register page</a></form></div>
<div class="card"><h2>Install on the router</h2>
<p class="muted">Paste in the router terminal (Safe Mode not needed). It downloads the login, status and logout pages from
Hubs into the HotSpot folder and lets devices reach Hubs before they log in (for Register / Change password).
Run it again after every change above. Back to MikroTik's own pages: <code>/ip hotspot reset-html hotspot1</code>.</p>
<textarea readonly rows="14" class="code">{e(hotspot.install_script(site, b))}</textarea></div>"""
        self.page(f"{site['name']} · login page", body, sess)

    def routeros(self, sess, site):
        p = core.site_dir(site["id"]) / "routeros" / f"{site['id']}.rsc"
        if not p.exists():
            raise HubsError("script not rendered yet: run `./hubs routeros " + site["id"] + "` on the server")
        con = self.db()
        with core.tx(con):
            core.audit(con, f"web:{sess['user']}", "routeros.download", site["id"])
        con.close()
        self.send(200, p.read_bytes(), "text/plain; charset=utf-8",
                  {"Content-Disposition": f'attachment; filename="{site["id"]}.rsc"'})

    def audit_page(self, sess):
        con = self.db()
        rows = con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
        con.close()
        tr = "".join(f"<tr><td>{fmt_ts(r['ts'])}</td><td>{e(r['actor'])}</td><td>{e(r['site'] or '-')}</td>"
                     f"<td>{e(r['action'])}</td><td>{e(r['detail'])}</td></tr>" for r in rows)
        self.page("Audit", f"<h1>Audit log</h1><table><tr><th>When</th><th>Who</th><th>Site</th><th>Action</th><th>Detail</th></tr>{tr}</table>", sess)


def main():
    core.control()  # fail fast if state is missing
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), App)
    srv.daemon_threads = True
    print(f"hubs-admin listening on :{PORT} (secure cookies: {SECURE})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
