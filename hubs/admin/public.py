"""Public pages under /p/<site>/ (no admin login): self-registration, the guest's waiting page,
self-service password change, and the branded HotSpot files the router downloads.

Served through NPM *without* the Insider Apps gate (location /p/). Nothing here reads the admin
session or trusts X-Portal-* headers. Forms carry a signed, time-limited token and are checked for
Origin; all guests of a site share one public IP (NAT), so limits are per site and per account.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hubsctl import core, hotspot, ops  # noqa: E402
from hubsctl.core import HubsError  # noqa: E402

PUBLIC_HOSTS = {h.strip().lower() for h in os.environ.get("HUBS_PUBLIC_HOSTS", "hubs.insider.co.tz").split(",") if h.strip()}
TOKEN_TTL = 2 * 3600
SITE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
TYPES = {"html": "text/html; charset=utf-8", "js": "application/javascript; charset=utf-8",
         "png": "image/png", "jpg": "image/jpeg", "svg": "image/svg+xml"}
PAGE_CSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

_lock = threading.Lock()
_hits: dict[str, list[float]] = {}


def limited(key: str, limit: int, window: int, count: bool = True) -> bool:
    t = time.time()
    with _lock:
        h = [x for x in _hits.get(key, []) if t - x < window]
        if count:
            h.append(t)
        _hits[key] = h
        if len(_hits) > 20000:
            _hits.clear()
        return len(h) > limit


def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _key() -> bytes:
    p = core.VAR / "control" / "web.key"
    if not p.exists():
        core.write_private(p, secrets.token_hex(32) + "\n")
    return p.read_text().strip().encode()


def form_token(site_id: str) -> str:
    ts = str(int(time.time()))
    return ts + "." + hmac.new(_key(), f"{site_id}|{ts}".encode(), hashlib.sha256).hexdigest()[:32]


def token_ok(site_id: str, tok: str) -> bool:
    try:
        ts, sig = tok.split(".", 1)
        age = time.time() - int(ts)
    except (ValueError, AttributeError):
        return False
    good = hmac.new(_key(), f"{site_id}|{ts}".encode(), hashlib.sha256).hexdigest()[:32]
    return 0 <= age <= TOKEN_TTL and hmac.compare_digest(sig, good)


class PublicMixin:
    """Mixed into the admin App handler; only handles paths under /p/."""

    def pub_origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        got = urllib.parse.urlparse(origin).netloc.lower()
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")).lower()
        return got == host or got in PUBLIC_HOSTS

    pbase = ""  # URL prefix of the current public page: /p/<site> or /<tenant>/<site> (set by the dispatcher)

    def base(self, site):
        return self.pbase or f"/p/{site['id']}"

    def pub_site(self, sid):
        if not SITE_ID_RE.match(sid or ""):
            return None
        con = core.control()
        try:
            return dict(core.get_site(con, sid))
        except HubsError:
            return None
        finally:
            con.close()

    def pub_page(self, site, b, title, body, code=200, refresh=0):
        sid = e(site["id"])
        lf = hotspot.logo_file(b)
        logo = f'<img class="logo" src="/p/{sid}/hotspot/{e(lf[0])}" alt="">' if lf else ""
        contact = hotspot._contact_html(b)
        name = e(b["title"] or site["name"])
        meta = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
        doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
{meta}<title>{e(title)} · {name}</title><link rel="stylesheet" href="/p/{sid}/brand.css"></head>
<body><div class="box">{logo}<h1>{name}</h1><h2>{e(title)}</h2>{body}{contact}<div class="foot">{e(b['footer'])}</div></div></body></html>"""
        self.send(code, doc, headers={"Content-Security-Policy": PAGE_CSP})

    def pub_get(self, path, qs, parts=None):
        parts = parts or path.strip("/").split("/")  # p, site, ...
        site = self.pub_site(parts[1] if len(parts) > 1 else "")
        if not site or len(parts) < 3:
            return self.send(404, "Not found", "text/plain")
        b = hotspot.branding(site["id"])
        what = parts[2]
        if what == "brand.css" and len(parts) == 3:
            css = hotspot._css(b) + "h2{font-size:16px;font-weight:600;margin:2px 0 10px}label{display:block;text-align:left;font-size:13px;color:#6b6e76;margin-top:8px}" \
                  ".ok{background:#dcfce7;color:#166534;padding:12px;border-radius:12px;font-size:15px}.pw{font-family:ui-monospace,monospace;font-size:20px;letter-spacing:1px}" \
                  ".chk{display:flex;gap:8px;align-items:flex-start;text-align:left;font-size:13px;color:#6b6e76;margin:10px 0}.chk input{width:auto;margin:2px 0}.hp{display:none}"
            return self.send(200, css, "text/css; charset=utf-8", {"Cache-Control": "no-cache"})
        if what == "hotspot" and len(parts) == 4:
            files = hotspot.render_hotspot(site, b)
            name = parts[3]
            if name not in files:
                return self.send(404, "Not found", "text/plain")
            ext = name.rsplit(".", 1)[-1]
            hdr = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; sandbox"}
            return self.send(200, files[name], TYPES.get(ext, "application/octet-stream"), hdr)
        if what == "register" and len(parts) == 3:
            if b["register"] != "1":
                return self.pub_page(site, b, "Registration", '<p>Self-registration is not available here. Please ask the reception.</p>', 404)
            return self.register_form(site, b, mac=qs.get("mac", ""))
        if what == "r" and len(parts) == 4:
            return self.registration_status(site, b, parts[3])
        if what == "password" and len(parts) == 3:
            if b["password"] != "1":
                return self.pub_page(site, b, "Change password", '<p>Not available here. Please ask the reception.</p>', 404)
            return self.password_form(site, b)
        return self.send(404, "Not found", "text/plain")

    def pub_post(self, path, f, parts=None):
        parts = parts or path.strip("/").split("/")
        site = self.pub_site(parts[1] if len(parts) > 1 else "")
        if not site or len(parts) != 3:
            return self.send(404, "Not found", "text/plain")
        b = hotspot.branding(site["id"])
        if not self.pub_origin_ok() or not token_ok(site["id"], f.get("t", "")):
            return self.pub_page(site, b, "Please try again", f'<p>The form expired. <a href="{e(self.base(site))}/{e(parts[2])}">Reload it</a> and try again.</p>', 403)
        if f.get("website"):  # honeypot: humans never see this field
            return self.pub_page(site, b, "Thank you", "<p>Request received.</p>")
        if parts[2] == "register" and b["register"] == "1":
            return self.register_submit(site, b, f)
        if parts[2] == "password" and b["password"] == "1":
            return self.password_submit(site, b, f)
        return self.send(404, "Not found", "text/plain")

    # ------------------------------------------------------------------ registration
    def register_form(self, site, b, msg="", v=None, mac=""):
        v = v or {}
        sid = e(site["id"])
        err = f'<div class="err">{e(msg)}</div>' if msg else ""
        body = f"""<p>Ask for Wi-Fi access. An administrator approves your request; this page then shows your login.</p>{err}
<form method="post" action="{e(self.base(site))}/register"><input type="hidden" name="t" value="{e(form_token(site['id']))}">
<input type="hidden" name="mac" value="{e(v.get('mac', mac))}"><input class="hp" name="website" tabindex="-1" autocomplete="off">
<label>First name<input name="first" required maxlength="40" value="{e(v.get('first', ''))}" autocomplete="given-name"></label>
<label>Middle name (optional)<input name="middle" maxlength="40" value="{e(v.get('middle', ''))}" autocomplete="additional-name"></label>
<label>Last name<input name="last" required maxlength="40" value="{e(v.get('last', ''))}" autocomplete="family-name"></label>
<label>Phone number<input name="phone" inputmode="tel" maxlength="20" placeholder="0712 345 678" value="{e(v.get('phone', ''))}" autocomplete="tel"></label>
<label>Email<input name="email" type="email" maxlength="120" placeholder="you@example.com" value="{e(v.get('email', ''))}" autocomplete="email"></label>
<p class="muted" style="font-size:12px">Phone or email is required. Either one can be used to sign in later.</p>
<label>Room, company or reason (optional)<input name="note" maxlength="100" value="{e(v.get('note', ''))}"></label>
<label class="chk"><input type="checkbox" name="consent" value="1" required> I agree that my name, phone and email are kept for Wi-Fi access and security, and that the websites (domains, not pages) I visit while connected are recorded against my account. All of it is deleted after 90 days.</label>
<button type="submit">Send request</button></form>"""
        self.pub_page(site, b, "Register for Wi-Fi", body, 400 if msg else 200)

    def register_submit(self, site, b, f):
        sid = site["id"]
        if limited(f"reg:{sid}", 30, 600):
            return self.register_form(site, b, "Too many requests right now. Please try again in a few minutes.", f)
        if f.get("consent") != "1":
            return self.register_form(site, b, "Please tick the box to agree.", f)
        try:
            token = ops.register(sid, f.get("first", ""), f.get("middle", ""), f.get("last", ""), f.get("phone", ""),
                                 f.get("email", ""), f.get("note", ""), f.get("mac", ""))
        except HubsError as ex:
            return self.register_form(site, b, str(ex), f)
        con = core.control()
        with core.tx(con):
            core.audit(con, "self:guest", "registration.new", sid, "")
        con.close()
        return self.redirect(f"{self.base(site)}/r/{urllib.parse.quote(token)}")

    def registration_status(self, site, b, token):
        if limited(f"rs:{site['id']}", 600, 600):
            return self.pub_page(site, b, "Please wait", "<p>Busy. Try again in a minute.</p>", 429)
        r = ops.registration_status(site["id"], token)
        if not r:
            return self.pub_page(site, b, "Request not found", "<p>This link is not valid (or the request was deleted).</p>", 404)
        if r["status"] == "pending":
            return self.pub_page(site, b, "Waiting for approval",
                                 f"<p>Thank you, {e(r['name'])}. Your request was sent. Keep this page open: it refreshes by itself "
                                 "and shows your login as soon as an administrator approves it.</p>", refresh=15)
        if r["status"] == "approved" and r["pw_once"]:
            return self.pub_page(site, b, "Approved", f"""<div class="ok">Your Wi-Fi login (shown only once, write it down):</div>
<p>Username<br><span class="pw">{e(r['username'])}</span></p><p>Password<br><span class="pw">{e(r['pw_once'])}</span></p>
<p>Go back to the Wi-Fi sign-in page and use these. You can change the password later with "Change password".</p>""")
        if r["status"] in ("approved", "collected"):
            return self.pub_page(site, b, "Approved", f"<p>Your request was approved (username <b>{e(r['username'])}</b>). "
                                 "The password was already shown. If you lost it, ask the reception to reset it.</p>")
        reason = f"<p>Reason: {e(r['reason'])}</p>" if r["reason"] else ""
        return self.pub_page(site, b, "Not approved", f"<p>Sorry, your request was not approved.</p>{reason}")

    # ------------------------------------------------------------------ password change
    def password_form(self, site, b, msg="", ok="", user=""):
        sid = e(site["id"])
        note = f'<div class="err">{e(msg)}</div>' if msg else (f'<div class="ok">{e(ok)}</div>' if ok else "")
        body = f"""<p>Change the password of your Wi-Fi account.</p>{note}
<form method="post" action="{e(self.base(site))}/password"><input type="hidden" name="t" value="{e(form_token(site['id']))}">
<input class="hp" name="website" tabindex="-1" autocomplete="off">
<label>Username, phone or email<input name="username" required maxlength="64" value="{e(user)}" autocomplete="username" autocapitalize="off"></label>
<label>Current password<input name="current" type="password" required autocomplete="current-password"></label>
<label>New password (6-64 characters, no spaces)<input name="new" type="password" required minlength="6" maxlength="64" autocomplete="new-password"></label>
<label>New password again<input name="new2" type="password" required minlength="6" maxlength="64" autocomplete="new-password"></label>
<button type="submit">Change password</button></form>"""
        self.pub_page(site, b, "Change password", body, 400 if msg else 200)

    def password_submit(self, site, b, f):
        sid, u = site["id"], (f.get("username") or "").strip()
        if limited(f"pwsite:{sid}", 60, 900) or limited(f"pwfail:{sid}:{u.lower()}", 4, 900, count=False):  # locked once 5 failures are recorded
            return self.password_form(site, b, "Too many attempts. Wait 15 minutes and try again.", user=u)
        if f.get("new") != f.get("new2"):
            return self.password_form(site, b, "The two new passwords are different.", user=u)
        try:
            ops.change_password(sid, u, f.get("current", ""), f.get("new", ""))
        except HubsError as ex:
            if "Wrong" in str(ex) or "not found" in str(ex):
                limited(f"pwfail:{sid}:{u.lower()}", 5, 900)
            return self.password_form(site, b, str(ex), user=u)
        con = core.control()
        with core.tx(con):
            core.audit(con, f"self:{u}", "user.password-self", sid, f"user={u}")
        con.close()
        return self.password_form(site, b, ok="Password changed. Use the new one next time you sign in.")
