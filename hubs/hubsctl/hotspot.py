"""Per-site branding and the MikroTik HotSpot login pages generated from it.

The router serves these files itself (html-directory, e.g. flash/hotspot). Hubs only
generates them; the router downloads them once with `/tool fetch` (see install_script).
Nothing here is secret: the files are public on purpose.
"""
from __future__ import annotations

import base64
import html
import re

from . import core
from .core import HubsError, site_db

BRAND_DEFAULTS = {
    "title": "",                 # empty = site name
    "welcome": "Welcome! Sign in to use the Wi-Fi.",
    "primary": "#2B2D31",
    "accent": "#D0161D",
    "footer": "Powered by Insider Hubs",
    "register": "1",             # show "Register" link
    "password": "1",             # show "Change password" link
    "codes": "1",                # show "Have a code?" box
    "router_host": "192.168.88.1",  # address guests reach the router login page on (used in voucher QR codes)
    "logo_mime": "",
    "logo_b64": "",
}
COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
LOGO_TYPES = {"image/png": "png", "image/jpeg": "jpg", "image/svg+xml": "svg"}
LOGO_MAX = 150 * 1024
PUBLIC_BASE = "https://hubs.insider.co.tz"


def branding(site_id: str) -> dict:
    con = site_db(site_id)
    b = dict(BRAND_DEFAULTS)
    b.update({r[0]: r[1] for r in con.execute("SELECT key, value FROM hubs_branding")})
    con.close()
    b.update({"contact_phone": "", "contact_email": "", "tenant_name": "", "slug": ""})
    try:  # the tenant supplies contacts and a fallback logo
        c = core.control()
        t = c.execute("SELECT t.* FROM sites s JOIN tenants t ON t.id=s.tenant_id WHERE s.id=?", (site_id,)).fetchone()
        c.close()
    except HubsError:
        t = None
    if t:
        b.update(contact_phone=t["contact_phone"], contact_email=t["contact_email"], slug=t["slug"],
                 tenant_name=t["display_name"] or t["name"])
        if not b["logo_b64"] and t["logo_b64"]:
            b["logo_mime"], b["logo_b64"] = t["logo_mime"], t["logo_b64"]
    return b


def save_branding(site_id: str, values: dict, logo: bytes | None = None, remove_logo: bool = False) -> None:
    upd = {}
    for k in ("title", "welcome", "footer"):
        if k in values:
            upd[k] = (values.get(k) or "").strip()[:200]
    for k in ("primary", "accent"):
        v = (values.get(k) or "").strip()
        if v:
            if not COLOR_RE.match(v):
                raise HubsError(f"{k} colour must look like #RRGGBB")
            upd[k] = v
    for k in ("register", "password", "codes"):
        if k in values:
            upd[k] = "1" if values.get(k) in ("1", "on", "yes", True) else "0"
    if "router_host" in values:
        v = (values.get("router_host") or "").strip().lower() or BRAND_DEFAULTS["router_host"]
        if not re.match(r"^[a-z0-9]([a-z0-9.-]{0,60}[a-z0-9])?$", v):
            raise HubsError("router address must be an IP or host name, e.g. 192.168.88.1")
        upd["router_host"] = v
    if remove_logo:
        upd["logo_mime"], upd["logo_b64"] = "", ""
    elif logo:
        mime = sniff_logo(logo)
        upd["logo_mime"], upd["logo_b64"] = mime, base64.b64encode(logo).decode()
    con = site_db(site_id)
    with con:
        for k, v in upd.items():
            con.execute("INSERT INTO hubs_branding(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
    con.close()


def sniff_logo(data: bytes) -> str:
    if len(data) > LOGO_MAX:
        raise HubsError(f"logo too large ({len(data) // 1024} KB): keep it under {LOGO_MAX // 1024} KB (router flash is small)")
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    head = data[:2048].lstrip().lower()
    if head.startswith(b"<?xml") or head.startswith(b"<svg") or b"<svg" in head[:600]:
        if re.search(rb"<script|on[a-z]+\s*=|javascript:|<foreignobject", data, re.I):
            raise HubsError("SVG logo must not contain scripts or event handlers")
        return "image/svg+xml"
    raise HubsError("logo must be PNG, JPEG or SVG")


def logo_file(b: dict) -> tuple[str, bytes] | None:
    if not b.get("logo_b64"):
        return None
    return f"hubs-logo.{LOGO_TYPES.get(b['logo_mime'], 'png')}", base64.b64decode(b["logo_b64"])


# ----------------------------------------------------------------------------- router pages

MD5_JS = """/* MD5 for MikroTik HTTP-CHAP (Insider Hubs). Works on "binary" strings: each char code is one byte. */
function hexMD5(s) {
  function add(x, y) { var l = (x & 0xFFFF) + (y & 0xFFFF); return (((x >> 16) + (y >> 16) + (l >> 16)) << 16) | (l & 0xFFFF); }
  function rol(n, c) { return (n << c) | (n >>> (32 - c)); }
  var S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21], K = [], i, j;
  for (i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
  var n = s.length, nb = ((n + 8) >> 6) + 1, X = [];
  for (i = 0; i < nb * 16; i++) X[i] = 0;
  for (i = 0; i < n; i++) X[i >> 2] |= (s.charCodeAt(i) & 0xFF) << ((i % 4) * 8);
  X[n >> 2] |= 0x80 << ((n % 4) * 8);
  X[nb * 16 - 2] = n * 8;
  var a = 1732584193, b = -271733879, c = -1732584194, d = 271733878;
  for (i = 0; i < X.length; i += 16) {
    var A = a, B = b, C = c, D = d, F, g, t;
    for (j = 0; j < 64; j++) {
      if (j < 16) { F = (B & C) | (~B & D); g = j; }
      else if (j < 32) { F = (D & B) | (~D & C); g = (5 * j + 1) % 16; }
      else if (j < 48) { F = B ^ C ^ D; g = (3 * j + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * j) % 16; }
      t = D; D = C; C = B;
      B = add(B, rol(add(add(A, F), add(K[j], X[i + g])), S[(j >> 4) * 4 + (j % 4)]));
      A = t;
    }
    a = add(a, A); b = add(b, B); c = add(c, C); d = add(d, D);
  }
  var out = "", w = [a, b, c, d];
  for (i = 0; i < 4; i++) for (j = 0; j < 4; j++) out += ("0" + ((w[i] >>> (j * 8)) & 255).toString(16)).slice(-2);
  return out;
}
"""


def _css(b: dict) -> str:
    return f"""*{{box-sizing:border-box}}body{{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background:#f4f4f5;color:{b['primary']};min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}}
.box{{background:#fff;max-width:380px;width:100%;border-radius:18px;box-shadow:0 2px 12px rgba(0,0,0,.08);
padding:26px 24px;border-top:6px solid {b['accent']};text-align:center}}
.logo{{max-width:180px;max-height:90px;margin:0 auto 10px;display:block}}h1{{font-size:20px;margin:6px 0}}
p{{color:#6b6e76;font-size:14px;margin:6px 0 14px}}input{{width:100%;padding:12px 14px;margin:6px 0;border:1px solid #d4d4d8;
border-radius:999px;font-size:16px}}button,.btn{{width:100%;padding:12px;margin-top:8px;border:0;border-radius:999px;
background:{b['accent']};color:#fff;font-size:16px;font-weight:600;cursor:pointer;text-decoration:none;display:block}}
.alt{{background:#e4e4e7;color:{b['primary']}}}.err{{background:#fee2e2;color:#991b1b;padding:10px;border-radius:12px;font-size:14px}}
.links{{margin-top:16px;font-size:14px}}.links a{{color:{b['accent']};margin:0 8px}}.sep{{margin:16px 0 6px;color:#a1a1aa;font-size:13px}}
.foot{{margin-top:18px;font-size:12px;color:#a1a1aa}}table{{width:100%;font-size:14px;text-align:left}}td{{padding:4px 0}}
td+td{{text-align:right;font-weight:600}}"""


def _contact_html(b: dict) -> str:
    bits = [html.escape(x) for x in (b.get("contact_phone"), b.get("contact_email")) if x]
    return f'<p style="font-size:13px;margin-top:16px">Need help? {" · ".join(bits)}</p>' if bits else ""


def _shell(b: dict, site_name: str, body: str, head_extra: str = "") -> str:
    title = html.escape(b["title"] or site_name)
    lf = logo_file(b)
    logo = f'<img class="logo" src="/{lf[0]}" alt="{title}">' if lf else ""
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="pragma" content="no-cache"><meta http-equiv="expires" content="-1">
<title>{title}</title><style>{_css(b)}</style>{head_extra}</head>
<body><div class="box">{logo}<h1>{title}</h1>{body}
{_contact_html(b)}<div class="foot">{html.escape(b['footer'])}</div></div></body></html>
"""


def render_hotspot(site: dict, b: dict | None = None) -> dict[str, bytes]:
    """Files for the router's html-directory. $(...) are MikroTik HotSpot variables."""
    b = b or branding(site["id"])
    sid = site["id"]
    links = []
    if b["register"] == "1":
        links.append(f'<a href="{PUBLIC_BASE}/p/{sid}/register?mac=$(mac-esc)">Register</a>')
    if b["password"] == "1":
        links.append(f'<a href="{PUBLIC_BASE}/p/{sid}/password">Change password</a>')
    links_html = f'<div class="links">{"".join(links)}</div>' if links else ""
    code_box = ""
    if b["codes"] == "1":
        code_box = """<div class="sep">Have a code?</div>
<form name="code" onsubmit="return useCode()"><input name="code" placeholder="Enter code" inputmode="numeric" autocomplete="off">
<button class="alt" type="submit">Use code</button></form>"""
    login = f"""<p>{html.escape(b['welcome'])}</p>
$(if error)<div class="err">$(error)</div>$(endif)
$(if chap-id)
<form name="sendin" action="$(link-login-only)" method="post" style="display:none">
<input type="hidden" name="username"><input type="hidden" name="password">
<input type="hidden" name="dst" value="$(link-orig)"><input type="hidden" name="popup" value="true"></form>
<script src="/md5.js"></script>
$(endif)
<script>
function doLogin() {{
$(if chap-id)
  document.sendin.username.value = document.login.username.value;
  document.sendin.password.value = hexMD5('$(chap-id)' + document.login.password.value + '$(chap-challenge)');
  document.sendin.submit();
  return false;
$(else)
  return true;
$(endif)
}}
function useCode() {{
  var c = document.code.code.value.replace(/\\s+/g, '');
  if (!c) return false;
  document.login.username.value = c; document.login.password.value = c;
  if (doLogin()) document.login.submit();
  return false;
}}
// A scanned voucher QR opens this page as /login?code=XXXX: fill the code and sign in.
(function () {{
  var m = /[?&]code=([A-Za-z0-9]{{4,40}})(?:&|$)/.exec(location.search);
  if (m && document.code) {{ window.addEventListener('load', function () {{ document.code.code.value = m[1]; useCode(); }}); }}
}})();
</script>
<form name="login" action="$(link-login-only)" method="post" onsubmit="return doLogin()">
<input type="hidden" name="dst" value="$(link-orig)"><input type="hidden" name="popup" value="true">
<input name="username" value="$(username)" placeholder="Username" autocomplete="username" autocapitalize="off" autocorrect="off">
<input name="password" type="password" placeholder="Password" autocomplete="current-password">
<button type="submit">Sign in</button></form>
{code_box}{links_html}
<p class="foot">By signing in you agree that we record the websites (domains, not pages) you visit while connected, linked to your account, and keep this for {core.DNS_RETENTION_DAYS} days.</p>"""
    status = f"""<p>You are connected.</p>
<table><tr><td>User</td><td>$(username)</td></tr><tr><td>Online</td><td>$(uptime)</td></tr>
$(if session-time-left)<tr><td>Time left</td><td>$(session-time-left)</td></tr>$(endif)
<tr><td>Downloaded</td><td>$(bytes-out-nice)</td></tr><tr><td>Uploaded</td><td>$(bytes-in-nice)</td></tr></table>
<form action="$(link-logout)" method="post"><input type="hidden" name="erase-cookie" value="on"><button type="submit" class="alt">Log out</button></form>
{'<div class="links"><a href="' + PUBLIC_BASE + '/p/' + sid + '/password">Change password</a></div>' if b['password'] == '1' else ''}"""
    alogin = """<p>You are connected. Redirecting…</p><a class="btn" href="$(link-redirect)">Continue</a>"""
    logout = """<p>You have logged out.</p><a class="btn" href="$(link-login)">Sign in again</a>"""
    error = """<div class="err">$(error)</div><a class="btn" href="$(link-login)">Back</a>"""
    name = site["name"]
    files = {
        "login.html": _shell(b, name, login),
        "status.html": _shell(b, name, status, '<meta http-equiv="refresh" content="60">'),
        "alogin.html": _shell(b, name, alogin, '<meta http-equiv="refresh" content="2; url=$(link-redirect)">'),
        "logout.html": _shell(b, name, logout),
        "error.html": _shell(b, name, error),
    }
    out = {k: v.encode() for k, v in files.items()}
    out["md5.js"] = MD5_JS.encode()
    lf = logo_file(b)
    if lf:
        out[lf[0]] = lf[1]
    return out


HOTSPOT_FILES = ("login.html", "status.html", "alogin.html", "logout.html", "error.html", "md5.js")


def install_script(site: dict, b: dict | None = None, html_dir: str = "flash/hotspot") -> str:
    """RouterOS commands: download the branded pages from Hubs + let guests reach Hubs before login."""
    b = b or branding(site["id"])
    sid = site["id"]
    names = list(HOTSPOT_FILES)
    lf = logo_file(b)
    if lf:
        names.append(lf[0])
    lines = [f"# Insider Hubs login page for {site['name']} ({sid}). Re-run after changing branding.",
             f"# HotSpot html-directory: {html_dir}  (check: /ip hotspot profile print detail)"]
    for n in names:
        lines.append(f'/tool fetch url="{PUBLIC_BASE}/p/{sid}/hotspot/{n}" dst-path="{html_dir}/{n}" mode=https')
    lines += [
        "# Let devices reach the Hubs registration / password pages before they log in:",
        ':if ([:len [/ip hotspot walled-garden find dst-host="hubs.insider.co.tz"]] = 0) do={ '
        '/ip hotspot walled-garden add dst-host="hubs.insider.co.tz" comment="hubs: register/password" }',
        ':if ([:len [/ip hotspot walled-garden ip find dst-host="hubs.insider.co.tz"]] = 0) do={ '
        '/ip hotspot walled-garden ip add dst-host="hubs.insider.co.tz" action=accept comment="hubs: register/password (https)" }',
    ]
    return "\n".join(lines) + "\n"
