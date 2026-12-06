"""Browsing page (daily domain counts per person) and the collector endpoint the router posts DNS lookups to."""
from __future__ import annotations

import html
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hubsctl import core, dnslog, hotspot  # noqa: E402
from hubsctl.core import HubsError  # noqa: E402


def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


class BrowsingMixin:
    # ------------------------------------------------------------------ router -> Hubs
    def dns_ingest(self, path):
        parts = path.strip("/").split("/")
        site = self.pub_site(parts[1]) if len(parts) == 3 else None
        if not site or not dnslog.token_ok(site["id"], self.headers.get("X-Hubs-Token", "")):
            self.rfile.read(min(int(self.headers.get("Content-Length") or 0), dnslog.MAX_BODY))
            return self.send(403, "Forbidden", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        if n > dnslog.MAX_BODY:
            return self.send(413, "Too large", "text/plain")
        r = dnslog.ingest(site["id"], self.rfile.read(n).decode("utf-8", "replace"))
        return self.send(200, f"ok {r['pairs']}", "text/plain")

    # ------------------------------------------------------------------ admin page
    def browsing_page(self, sess, site, qs, flash=""):
        sid, csrf = e(site["id"]), e(sess["csrf"])
        days = self.days(qs)
        user, cat = qs.get("user", "").strip()[:64], qs.get("category", "").strip()[:40]
        r = dnslog.summary(site["id"], days, user, cat)
        q = urllib.parse.urlencode({k: v for k, v in (("days", days), ("user", user), ("category", cat)) if v})
        cats = "".join(f"<tr><td><a href=\"/site/{sid}/browsing?days={days}&amp;category={urllib.parse.quote(c['category'])}"
                       f"{'&amp;user=' + urllib.parse.quote(user) if user else ''}\">{e(c['category'])}</a></td>"
                       f"<td class='num'>{c['hits']}</td><td class='num'>{c['domains']}</td><td class='num'>{c['users']}</td></tr>"
                       for c in r["categories"]) or '<tr><td colspan="4" class="muted">No data yet.</td></tr>'
        doms = "".join(f"<tr><td>{e(d['domain'])}</td><td>{e(d['category'])}</td><td class='num'>{d['hits']}</td><td class='num'>{d['users']}</td></tr>"
                       for d in r["domains"])
        users = "".join(f"<tr><td><a href=\"/site/{sid}/browsing?days={days}&amp;user={urllib.parse.quote(u['username'])}"
                        f"{'&amp;category=' + urllib.parse.quote(cat) if cat else ''}\">{e(u['username'])}</a></td>"
                        f"<td class='num'>{u['hits']}</td><td class='num'>{u['domains']}</td></tr>" for u in r["users"])
        filt = f'<p>Filtered: {e(user or "all people")} · {e(cat or "all categories")} · <a href="/site/{sid}/browsing?days={days}">clear</a></p>' if (user or cat) else ""
        script = ""
        if sess["role"] in ("platform", "site", "tenant") and qs.get("script") == "1":
            script = (f'<div class="card mb"><h2>Router commands</h2><p class="muted">Paste on the router in Safe Mode. Contains this site\'s log token. '
                      f'Check the two interface names on the first lines.</p><textarea readonly rows="16" class="code">{e(dnslog.router_script(site, hotspot.PUBLIC_BASE))}</textarea>'
                      f'<form method="post" action="/site/{sid}/browsing/rotate" onsubmit="return confirm(\'Make the old token stop working?\')">'
                      f'<input type="hidden" name="csrf" value="{csrf}"><button class="alt">Create a new token</button></form></div>')
        body = f"""{flash}<h1>{e(site['name'])}</h1>{self.tabs(site, "browsing")}
<div class="card mb"><h2>Browsing</h2>
<p class="muted">Daily counts of the websites (domains) each person looked up. No pages, no content. Kept {core.DNS_RETENTION_DAYS} days, then deleted;
guests are told on the login and registration pages. Devices not signed in show as {e(dnslog.UNKNOWN_USER)}. Categories come from a built-in list, so some sites show as Other.</p>
<form method="get" action="/site/{sid}/browsing" class="row mb">Last <select name="days">{''.join(f'<option value="{n}"{" selected" if n == days else ""}>{n} days</option>' for n in (1, 7, 30, 90))}</select>
<input name="user" value="{e(user)}" placeholder="username" size="14"><input name="category" value="{e(cat)}" placeholder="category" size="14">
<button>Show</button> <a class="btn alt" href="/site/{sid}/browsing.csv?{e(q)}">Download CSV</a> <a class="btn alt" href="/site/{sid}/browsing?script=1&amp;days={days}">Router setup</a></form>{filt}
<p class="muted">{r['days_stored']} day(s) stored.</p></div>{script}
<div class="grid2"><div class="card"><h3>By category</h3><table><tr><th>Category</th><th>Lookups</th><th>Sites</th><th>People</th></tr>{cats}</table></div>
<div class="card"><h3>People</h3><table><tr><th>Username</th><th>Lookups</th><th>Sites</th></tr>{users}</table></div></div>
<div class="card"><h3>Top sites</h3><table><tr><th>Site</th><th>Category</th><th>Lookups</th><th>People</th></tr>{doms}</table></div>"""
        self.page("Browsing", body, sess)

    def browsing_csv(self, sess, site, qs):
        con = self.db()
        with core.tx(con):
            core.audit(con, f"web:{sess['user']}", "browsing.export", site["id"], f"user={qs.get('user', '')}")
        con.close()
        text = dnslog.export_csv(site["id"], self.days(qs), qs.get("user", "").strip()[:64], qs.get("category", "").strip()[:40])
        self.send(200, "﻿" + text, "text/csv; charset=utf-8", {"Content-Disposition": f'attachment; filename="{site["id"]}-browsing.csv"'})

    def browsing_action(self, sess, site, parts, f):
        if parts == ["browsing", "rotate"]:
            dnslog.rotate_token(site["id"])
            con = self.db()
            with core.tx(con):
                core.audit(con, f"web:{sess['user']}", "browsing.token", site["id"], "rotated")
            con.close()
            return self.browsing_page(sess, site, {"script": "1"}, '<div class="flash ok">New token created. Paste the router commands again.</div>')
        return None
