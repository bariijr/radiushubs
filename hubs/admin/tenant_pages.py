"""Tenant portals (https://hubs.insider.co.tz/<slug>/...), tenant admin sign-in, and the Tenants page.

A tenant owns one or more sites. Its public portal shows display name, logo and contacts, and links to
each site's Register / Change password pages. The tenant is found by Host first (custom domains) and by
the first path segment second.
"""
from __future__ import annotations

import html
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hubsctl import core, hotspot, tenants  # noqa: E402
from hubsctl.core import HubsError  # noqa: E402

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"


def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


class TenantMixin:
    # ------------------------------------------------------------------ resolution
    def tenant_resolve(self, parts):
        """(tenant, remaining path parts) for /<slug>/... or a custom host name, else None."""
        con = self.db()
        try:
            host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")).lower()
            t = tenants.by_host(con, host)
            if t:
                return t, parts
            if parts and parts[0] and parts[0] not in tenants.RESERVED:
                t = tenants.by_slug(con, parts[0])
                if t:
                    return t, parts[1:]
        finally:
            con.close()
        return None

    def tenant_page(self, t, title, body, code=200):
        b = dict(hotspot.BRAND_DEFAULTS)
        lf = tenants.logo_of(t)
        logo = f'<img class="logo" src="/{e(t["slug"])}/logo" alt="">' if lf else ""
        name = e(tenants.display(t))
        bits = []
        if t["contact_phone"]:
            bits.append(f'<a href="tel:{e(t["contact_phone"])}">{e(t["contact_phone"])}</a>')
        if t["contact_email"]:
            bits.append(f'<a href="mailto:{e(t["contact_email"])}">{e(t["contact_email"])}</a>')
        contact = f'<p style="font-size:13px;margin-top:16px">Need help? {" · ".join(bits)}</p>' if bits else ""
        doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)} · {name}</title><style>{hotspot._css(b)}h2{{font-size:16px;font-weight:600;margin:2px 0 10px}}label{{display:block;text-align:left;font-size:13px;color:#6b6e76;margin-top:8px}}
.sub{{font-size:12px;color:#a1a1aa;margin-top:18px}}.sub a{{color:#a1a1aa}}.site{{border-top:1px solid #eee;padding-top:10px;margin-top:10px}}</style></head>
<body><div class="box">{logo}<h1>{name}</h1><h2>{e(title)}</h2>{body}{contact}<div class="foot">Powered by Insider Hubs</div></div></body></html>"""
        self.send(code, doc, headers={"Content-Security-Policy": CSP})

    # ------------------------------------------------------------------ public GET
    def tenant_get(self, t, rest, qs):
        slug = t["slug"]
        if not rest:
            return self.tenant_landing(t)
        if rest == ["logo"] or rest == ["logo.png"]:
            lf = tenants.logo_of(t)
            if not lf:
                return self.send(404, "Not found", "text/plain")
            return self.send(200, lf[1], {"png": "image/png", "jpg": "image/jpeg", "svg": "image/svg+xml"}[lf[0].rsplit(".", 1)[1]],
                             {"Content-Security-Policy": "default-src 'none'; sandbox", "Cache-Control": "no-cache"})
        if rest[0] == "admin" and len(rest) <= 2:
            return self.tenant_login_page(t)
        con = self.db()
        mine = tenants.tenant_sites(con, t["id"])
        con.close()
        ids = {s["id"] for s in mine}
        if rest[0] in ("register", "password", "r") and len(mine) == 1:      # single site: /<slug>/register
            sid, tail, base = mine[0]["id"], rest, f"/{slug}"
        elif rest[0] in ids:                                               # /<slug>/<site>/register
            sid, tail, base = rest[0], rest[1:], f"/{slug}/{rest[0]}"
        else:
            return self.tenant_page(t, "Not found", "<p>That page does not exist.</p>", 404)
        if not tail:
            return self.redirect(f"/{slug}")
        self.pbase = base
        return self.pub_get("", qs, parts=["p", sid, *tail])

    def tenant_post(self, t, rest, f):
        slug = t["slug"]
        if rest and rest[0] == "admin" and len(rest) <= 2:
            return self.login(f, tenant=t)
        con = self.db()
        mine = tenants.tenant_sites(con, t["id"])
        con.close()
        ids = {s["id"] for s in mine}
        if rest and rest[0] in ("register", "password") and len(mine) == 1:
            sid, tail, base = mine[0]["id"], rest, f"/{slug}"
        elif len(rest) >= 2 and rest[0] in ids:
            sid, tail, base = rest[0], rest[1:], f"/{slug}/{rest[0]}"
        else:
            return self.tenant_page(t, "Not found", "<p>That page does not exist.</p>", 404)
        self.pbase = base
        return self.pub_post("", f, parts=["p", sid, *tail])

    def tenant_landing(self, t):
        slug = t["slug"]
        con = self.db()
        mine = tenants.tenant_sites(con, t["id"])
        con.close()
        blocks = []
        for s in mine:
            try:
                b = hotspot.branding(s["id"])
            except HubsError:
                continue
            base = f"/{slug}" if len(mine) == 1 else f"/{slug}/{s['id']}"
            btn = []
            if b["register"] == "1":
                btn.append(f'<a class="btn" href="{e(base)}/register">Register for Wi-Fi</a>')
            if b["password"] == "1":
                btn.append(f'<a class="btn alt" href="{e(base)}/password">Change password</a>')
            head = f'<p><b>{e(s["name"])}</b></p>' if len(mine) > 1 else ""
            blocks.append(f'<div class="site">{head}{"".join(btn) or "<p>No self-service here yet.</p>"}</div>')
        body = (f"<p>Wi-Fi access and your account.</p>{''.join(blocks) or '<p>No sites yet.</p>'}"
                f'<p class="sub"><a href="/{e(slug)}/admin">Administrator sign in</a></p>')
        self.tenant_page(t, "Wi-Fi portal", body)

    def tenant_login_page(self, t, msg=""):
        flash = f'<div class="err">{e(msg)}</div>' if msg else ""
        body = f"""{flash}<form method="post" action="/{e(t['slug'])}/admin"><label>Username<input name="username" autocomplete="username" required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label><button>Sign in</button></form>"""
        self.tenant_page(t, "Administrator sign in", body, 401 if msg else 200)

    # ------------------------------------------------------------------ Tenants page (platform; tenant admins edit their own)
    def can_edit_tenant(self, sess, tid):
        return sess["role"] == "platform" or sess.get("tenant") == tid

    def tenants_page(self, sess, flash=""):
        con = self.db()
        rows = tenants.all_tenants(con)
        con.close()
        body = "".join(
            f'<tr><td><b>{e(tenants.display(t))}</b><br><span class="muted">{e(t["id"])}</span></td><td><code>/{e(t["slug"])}</code></td>'
            f'<td>{t["site_count"]}</td><td>{e(t["contact_phone"]) or "-"}<br>{e(t["contact_email"]) or "-"}</td>'
            f'<td><a class="btn alt" href="/tenants/{e(t["id"])}">Edit</a> <a class="btn alt" href="/{e(t["slug"])}">Open portal</a></td></tr>' for t in rows)
        self.page("Tenants", f"""{flash}<h1>Tenants</h1><p class="muted">A tenant is a customer that owns one or more sites. Its public portal is
<code>https://hubs.insider.co.tz/&lt;address&gt;</code>. Create tenants by adding a site (Add site).</p>
<table><tr><th>Tenant</th><th>Portal address</th><th>Sites</th><th>Contact</th><th></th></tr>{body}</table>""", sess)

    def tenant_edit_page(self, sess, tid, flash="", v=None):
        if not self.can_edit_tenant(sess, tid):
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        con = self.db()
        t = con.execute("SELECT * FROM tenants WHERE id=?", (tid,)).fetchone()
        con.close()
        if not t:
            return self.page("Not found", "<p>Not found.</p>", sess, 404)
        t = {**dict(t), **(v or {})}
        lf = tenants.logo_of(t)
        logo = (f'<p><img src="/{e(t["slug"])}/logo" alt="logo" style="max-height:80px;max-width:220px"></p>'
                f'<label><input type="checkbox" name="remove_logo" value="1"> remove logo</label>') if lf else '<p class="muted">No logo yet.</p>'
        slug_field = (f'<input name="slug" value="{e(t["slug"])}" pattern="[a-z0-9][a-z0-9-]{{1,31}}">' if sess["role"] == "platform"
                      else f'<code>/{e(t["slug"])}</code><input type="hidden" name="slug" value="{e(t["slug"])}">')
        body = f"""{flash}<h1>{e(tenants.display(t))}</h1><div class="card"><h2>Portal</h2>
<form method="post" action="/tenants/{e(tid)}/save" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{e(sess['csrf'])}">
{logo}<p><b>Logo</b> (PNG, JPEG or SVG, max 150 KB) <input type="file" name="logo" accept="image/png,image/jpeg,image/svg+xml"></p>
<p><label><b>Display name</b><br><input name="display_name" value="{e(t['display_name'] or t['name'])}" size="36" maxlength="80"></label></p>
<p><label><b>Portal address</b><br>hubs.insider.co.tz/{slug_field}</label></p>
<p class="row"><label><b>Contact phone</b><br><input name="contact_phone" value="{e(t['contact_phone'])}" size="20"></label>
<label><b>Contact email</b><br><input name="contact_email" value="{e(t['contact_email'])}" size="30"></label></p>
<button>Save</button> <a class="btn alt" href="/{e(t['slug'])}">Open portal</a></form>
<p class="muted">Changing the address breaks links people already saved or printed. The Wi-Fi login pages on routers keep working.</p></div>"""
        self.page("Tenant", body, sess)

    def tenants_action(self, sess, parts, f):
        if len(parts) == 3 and parts[2] == "save":
            tid = parts[1]
            if not self.can_edit_tenant(sess, tid):
                return self.page("Not found", "<p>Not found.</p>", sess, 404)
            con = self.db()
            try:
                if sess["role"] != "platform":  # tenant admins cannot move their own address
                    f["slug"] = con.execute("SELECT slug FROM tenants WHERE id=?", (tid,)).fetchone()["slug"]
                tenants.update(con, tid, display_name=f.get("display_name", ""), slug=f.get("slug", ""), phone=f.get("contact_phone", ""),
                               email=f.get("contact_email", ""), logo=self.files.get("logo"), remove_logo=f.get("remove_logo") == "1",
                               actor=f"web:{sess['user']}")
            except HubsError as ex:
                con.close()
                return self.tenant_edit_page(sess, tid, f'<div class="flash">{e(ex)}</div>', {
                    "display_name": f.get("display_name", ""), "contact_phone": f.get("contact_phone", ""), "contact_email": f.get("contact_email", "")})
            con.close()
            return self.tenant_edit_page(sess, tid, '<div class="flash ok">Saved.</div>')
        return self.page("Not found", "<p>Not found.</p>", sess, 404)
