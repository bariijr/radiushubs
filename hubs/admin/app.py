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
from hubsctl import core  # noqa: E402
from hubsctl.core import HubsError  # noqa: E402

SECURE = os.environ.get("HUBS_COOKIE_SECURE", "1") == "1"
COOKIE = "__Host-hubs" if SECURE else "hubs_session"
SESSION_TTL = 8 * 3600
LOCK_AFTER, LOCK_SECONDS = 5, 15 * 60
IP_WINDOW, IP_MAX = 15 * 60, 20
PORT = int(os.environ.get("HUBS_ADMIN_PORT", "8080"))
# Insider Apps single sign-on: NPM's auth_request gate (apps.insider.co.tz) sends
# X-Portal-User plus X-Portal-Secret. Trusted only when the secret matches, and only
# for usernames that also exist as enabled Hubs admins (roles/scope stay in Hubs).
PORTAL_SECRET = os.environ.get("HUBS_PORTAL_SECRET", "")
PORTAL_URL = os.environ.get("HUBS_PORTAL_URL", "https://apps.insider.co.tz")

_ip_hits: dict[str, list[float]] = {}
_ip_lock = threading.Lock()


def ip_limited(ip: str) -> bool:
    t = time.time()
    with _ip_lock:
        hits = [h for h in _ip_hits.get(ip, []) if t - h < IP_WINDOW]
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
td form{display:inline}input{padding:9px 12px;border:1px solid #d4d4d8;border-radius:999px;font-size:14px}
.flash{padding:12px 16px;border-radius:12px;margin-bottom:16px;background:#fff;border-left:6px solid var(--red)}
.ok{border-left-color:#16a34a}.pw{font-family:ui-monospace,monospace;font-size:18px;background:#f4f4f5;padding:4px 10px;border-radius:8px}
.login{max-width:380px;margin:80px auto}.login .card{padding:28px}.login input{width:100%;margin:6px 0 14px}
.tag{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;background:#dcfce7;color:#166534}
.tag.off{background:#fee2e2;color:#991b1b}.muted{color:var(--muted);font-size:13px}
"""


class App(BaseHTTPRequestHandler):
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
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def redirect(self, to: str, headers=None):
        h = {"Location": to}
        h.update(headers or {})
        self.send(303, "", headers=h)

    def form(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 64 * 1024:
            raise HubsError("request too large")
        raw = self.rfile.read(n).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}

    def db(self):
        return core.control()

    # ------------------------------------------------------------------ auth
    def session(self):
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        if COOKIE not in c:
            return None
        th = hashlib.sha256(c[COOKIE].value.encode()).hexdigest()
        con = self.db()
        r = con.execute("""SELECT s.csrf, a.username, a.role, a.sites FROM admin_sessions s
                           JOIN admins a ON a.username=s.username
                           WHERE s.token_hash=? AND s.expires_at>? AND a.disabled=0""", (th, core.now())).fetchone()
        con.close()
        if not r:
            return None
        return {"user": r["username"], "role": r["role"], "csrf": r["csrf"], "token_hash": th,
                "sites": None if r["role"] == "platform" else [s for s in r["sites"].split(",") if s]}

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
        r = con.execute("SELECT disabled FROM admins WHERE username=?", (u,)).fetchone()
        if not r or r["disabled"]:
            con.close()
            self.page("No Hubs access", f'<div class="card"><h2>No Hubs access</h2><p>You are signed in to Insider Apps as '
                      f'<b>{e(u)}</b>, but that name is not a Hubs admin. Ask a Hubs platform admin to run '
                      f'<code>./hubs admin add {e(u)}</code>.</p><p><a class="btn alt" href="{e(PORTAL_URL)}">Back to Insider Apps</a></p></div>',
                      code=403)
            return True
        token, t = secrets.token_urlsafe(32), core.now()
        with core.tx(con):
            con.execute("INSERT INTO admin_sessions(token_hash,username,csrf,created_at,expires_at) VALUES(?,?,?,?,?)",
                        (hashlib.sha256(token.encode()).hexdigest(), u, secrets.token_urlsafe(24), t, t + SESSION_TTL))
            core.audit(con, f"web:{u}", "admin.login", None, f"via=portal ip={self.client_ip()}")
        con.close()
        safe = path if path.startswith("/") and not path.startswith("//") else "/"
        self.redirect(safe, {"Set-Cookie": self.cookie(token, SESSION_TTL)})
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
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")
            if urllib.parse.urlparse(origin).netloc != host:
                return False
        return secrets.compare_digest(f.get("csrf", ""), sess["csrf"])

    # ------------------------------------------------------------------ pages
    def page(self, title, body, sess=None, code=200):
        nav = ""
        if sess:
            audit = '<a href="/audit">Audit</a>' if sess["role"] == "platform" else ""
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
            sess = self.session()
            if sess and self.portal_user() and self.portal_user() != sess["user"]:
                sess = None  # portal user changed: do not keep the other admin's session
            if not sess and path != "/login" and self.portal_sign_in(self.path):
                return
            if path == "/login":
                if not sess and self.portal_sign_in("/"):
                    return
                return self.login_page()
            if not sess:
                return self.redirect("/login")
            if path == "/":
                return self.dashboard(sess)
            if path == "/audit":
                if sess["role"] != "platform":
                    return self.page("Not found", "<p>Not found.</p>", sess, 404)
                return self.audit_page(sess)
            parts = path.strip("/").split("/")
            if len(parts) >= 2 and parts[0] == "site":
                site = self.require_site(sess, parts[1])
                if not site:
                    return self.page("Not found", "<p>Not found.</p>", sess, 404)
                if len(parts) == 2:
                    return self.site_page(sess, site)
                if len(parts) == 3 and parts[2] == "routeros.rsc" and sess["role"] == "platform":
                    return self.routeros(sess, site)
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        except HubsError as ex:
            return self.page("Error", f'<div class="flash">{e(ex)}</div>', None, 400)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            f = self.form()
            if path == "/login":
                return self.login(f)
            sess = self.session()
            if not sess:
                return self.redirect("/login")
            if not self.check_csrf(sess, f):
                return self.page("Forbidden", '<div class="flash">Form expired. Go back, reload and try again.</div>', sess, 403)
            if path == "/logout":
                con = self.db()
                con.execute("DELETE FROM admin_sessions WHERE token_hash=?", (sess["token_hash"],))
                con.close()
                return self.redirect("/login", {"Set-Cookie": self.cookie("", 0)})
            parts = path.strip("/").split("/")
            if len(parts) >= 3 and parts[0] == "site":
                site = self.require_site(sess, parts[1])
                if not site:
                    return self.page("Not found", "<p>Not found.</p>", sess, 404)
                return self.site_action(sess, site, parts[2:], f)
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        except HubsError as ex:
            sess = self.session()
            return self.page("Error", f'<div class="flash">{e(ex)}</div><a class="btn alt" href="/">Back</a>', sess, 400)

    # ------------------------------------------------------------------ login
    def cookie(self, value, max_age):
        attrs = f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
        return attrs + ("; Secure" if SECURE else "")

    def login_page(self, msg=""):
        flash = f'<div class="flash">{e(msg)}</div>' if msg else ""
        self.page("Sign in", f"""<div class="login">{flash}<div class="card"><h2>Sign in</h2>
<form method="post" action="/login"><label>Username<input name="username" autocomplete="username" required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button>Sign in</button></form></div></div>""", code=401 if msg else 200)

    def login(self, f):
        ip = self.client_ip()
        if ip_limited(ip):
            return self.login_page("Too many attempts. Wait 15 minutes.")
        u, pw = f.get("username", "").strip().lower(), f.get("password", "")
        con = self.db()
        r = con.execute("SELECT * FROM admins WHERE username=?", (u,)).fetchone()
        t = core.now()
        if r and r["locked_until"] > t:
            con.close()
            return self.login_page("Account temporarily locked. Try later.")
        good = core.verify_admin_password(pw, r["pw_hash"] if r else core.DUMMY_HASH) and r and not r["disabled"]
        if not good:
            if r:
                with core.tx(con):
                    failed = r["failed"] + 1
                    con.execute("UPDATE admins SET failed=?, locked_until=? WHERE username=?",
                                (failed, t + LOCK_SECONDS if failed >= LOCK_AFTER else 0, u))
                    core.audit(con, f"web:{u}", "admin.login-failed", None, f"ip={ip}")
            con.close()
            return self.login_page("Wrong username or password.")
        token = secrets.token_urlsafe(32)
        with core.tx(con):
            con.execute("DELETE FROM admin_sessions WHERE expires_at<?", (t,))
            con.execute("INSERT INTO admin_sessions(token_hash,username,csrf,created_at,expires_at) VALUES(?,?,?,?,?)",
                        (hashlib.sha256(token.encode()).hexdigest(), u, secrets.token_urlsafe(24), t, t + SESSION_TTL))
            con.execute("UPDATE admins SET failed=0, locked_until=0 WHERE username=?", (u,))
            core.audit(con, f"web:{u}", "admin.login", None, f"ip={ip}")
        con.close()
        self.redirect("/", {"Set-Cookie": self.cookie(token, SESSION_TTL)})

    # ------------------------------------------------------------------ views
    def dashboard(self, sess):
        cards = []
        for s in self.scoped_sites(sess):
            st = core.site_stats(s["id"])
            cards.append(f"""<div class="card"><a class="title" href="/site/{e(s['id'])}"><h2>{e(s['name'])}</h2></a>
<div class="kv"><span>Router (NAS)</span><span>{e(s['nas_ip'])}</span><span>RADIUS</span><span>{e(s['radius_alias'])}</span>
<span>Users</span><span>{e(st['users'])}</span><span>Online now</span><span>{e(st['online'])}</span>
<span>Last auth</span><span>{e(st['last_auth'] or 'never')} {e(st['last_auth_result'] or '')}</span>
<span>Last accounting</span><span>{e(st['last_acct'] or 'never')}</span></div>
<p><a class="btn" href="/site/{e(s['id'])}">Manage users</a></p></div>""")
        body = '<h1>Sites</h1><div class="cards">' + ("".join(cards) or "<p>No sites assigned to you.</p>") + "</div>"
        self.page("Sites", body, sess)

    def site_page(self, sess, site, flash=""):
        users = core.user_list(site["id"])
        csrf = e(sess["csrf"])
        sid = e(site["id"])
        rows = []
        for u in users:
            un = e(u["username"])
            q = urllib.parse.quote(u["username"], safe="")
            toggle = ("disable", "Disable") if u["status"] == "active" else ("enable", "Enable")
            rows.append(f"""<tr><td>{un}</td><td><span class="tag {'off' if u['status'] != 'active' else ''}">{e(u['status'])}</span></td>
<td>{'yes' if u['online'] else '-'}</td><td>{e(u['last_ok'] or '-')}</td><td>{e(u['note'])}</td><td>
<form method="post" action="/site/{sid}/user/{q}/{toggle[0]}"><input type="hidden" name="csrf" value="{csrf}"><button class="alt">{toggle[1]}</button></form>
<form method="post" action="/site/{sid}/user/{q}/reset"><input type="hidden" name="csrf" value="{csrf}"><button class="alt">Reset password</button></form>
</td></tr>""")
        rsc = (f'<a class="btn alt" href="/site/{sid}/routeros.rsc">Download RouterOS script</a>'
               if sess["role"] == "platform" else "")
        body = f"""{flash}<h1>{e(site['name'])}</h1>
<p class="muted">Router {e(site['nas_ip'])} → RADIUS {e(site['radius_alias'])} · one device per account · {rsc}</p>
<div class="card" style="margin-bottom:16px"><form method="post" action="/site/{sid}/user/add">
<input type="hidden" name="csrf" value="{csrf}"><input name="username" placeholder="username" required pattern="[A-Za-z0-9._@-]{{1,64}}">
<input name="note" placeholder="note (optional, no personal data needed)"> <button>Add user</button>
<span class="muted">A password is generated and shown once.</span></form></div>
<table><tr><th>User</th><th>Status</th><th>Online</th><th>Last login</th><th>Note</th><th></th></tr>{''.join(rows) or '<tr><td colspan=6>No users yet.</td></tr>'}</table>"""
        self.page(site["name"], body, sess)

    def site_action(self, sess, site, parts, f):
        sid = site["id"]
        con = self.db()
        actor = f"web:{sess['user']}"
        try:
            if parts == ["user", "add"]:
                u = f.get("username", "").strip()
                pw = core.user_add(sid, u, None, f.get("note", "").strip())
                with core.tx(con):
                    core.audit(con, actor, "user.add", sid, f"user={u}")
                return self.site_page(sess, site, self.pw_flash(u, pw, "created"))
            if len(parts) == 3 and parts[0] == "user":
                u = urllib.parse.unquote(parts[1])
                core.validate_username(u)
                act = parts[2]
                if act in ("disable", "enable"):
                    core.user_set_status(sid, u, "disabled" if act == "disable" else "active")
                    with core.tx(con):
                        core.audit(con, actor, f"user.{act}", sid, f"user={u}")
                    return self.redirect(f"/site/{urllib.parse.quote(sid)}")
                if act == "reset":
                    pw = core.user_reset(sid, u)
                    with core.tx(con):
                        core.audit(con, actor, "user.reset", sid, f"user={u}")
                    return self.site_page(sess, site, self.pw_flash(u, pw, "reset"))
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        finally:
            con.close()

    @staticmethod
    def pw_flash(u, pw, what):
        return (f'<div class="flash ok">User <b>{e(u)}</b> {what}. Password (shown once, give it privately): '
                f'<span class="pw">{e(pw)}</span></div>')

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
