"""Browsing log: the router posts DNS queries, Hubs keeps DAILY per-person domain counts only.

What is stored: (day, person, base domain, category, number of lookups). No URLs, no content, no timeline.
Retention is core.DNS_RETENTION_DAYS (90). Guests are told on the login and registration pages.
"""
from __future__ import annotations

import csv
import hmac
import io
import ipaddress
import os
import re
import secrets
import time

from . import core
from .core import HubsError

TOKEN_FILE = "dnslog.token"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,24}$")
SECOND_LEVEL = {"co", "com", "org", "or", "go", "ac", "ne", "net", "gov", "edu", "sc", "me"}
SKIP_SUFFIX = (".arpa", ".local", ".lan", ".localdomain", ".home", ".internal")
UNKNOWN_USER = "(unknown)"
MAX_BODY = 256 * 1024

CATEGORIES = {
    "Social": "facebook.com fbcdn.net instagram.com whatsapp.com whatsapp.net twitter.com x.com t.co tiktok.com tiktokcdn.com "
              "snapchat.com linkedin.com pinterest.com reddit.com telegram.org t.me threads.net discord.com",
    "Video & streaming": "youtube.com googlevideo.com ytimg.com netflix.com nflxvideo.net twitch.tv vimeo.com dailymotion.com "
                         "primevideo.com showmax.com hulu.com disneyplus.com spotify.com scdn.co soundcloud.com deezer.com",
    "Search & email": "google.com googleapis.com gstatic.com bing.com yahoo.com duckduckgo.com gmail.com outlook.com live.com "
                      "office.com office365.com zoho.com proton.me protonmail.com",
    "News": "bbc.com bbc.co.uk cnn.com nytimes.com theguardian.com aljazeera.com reuters.com mwananchi.co.tz thecitizen.co.tz "
            "dailynews.co.tz ippmedia.com millardayo.com jamiiforums.com",
    "Shopping": "amazon.com ebay.com alibaba.com aliexpress.com jumia.co.tz jumia.com kupatana.com temu.com shein.com",
    "Banking & payments": "paypal.com stripe.com mpesa.com vodacom.co.tz tigo.co.tz airtel.co.tz halotel.co.tz nmbbank.co.tz "
                          "crdbbank.com selcom.net tembocard.co.tz",
    "Cloud & software": "microsoft.com windowsupdate.com apple.com icloud.com mzstatic.com amazonaws.com cloudfront.net "
                        "akamaihd.net github.com dropbox.com zoom.us teams.microsoft.com slack.com adobe.com mozilla.org",
    "Games": "steampowered.com steamcontent.com epicgames.com roblox.com xboxlive.com playstation.com garena.com supercell.com "
             "ea.com riotgames.com",
    "Adult": "pornhub.com xvideos.com xnxx.com xhamster.com redtube.com onlyfans.com",
    "File sharing": "thepiratebay.org 1337x.to rarbg.to yts.mx nyaa.si utorrent.com bittorrent.com",
    "VPN & proxy": "nordvpn.com expressvpn.com surfshark.com protonvpn.com tunnelbear.com windscribe.com hotspotshield.com "
                   "psiphon.ca lantern.io torproject.org cyberghostvpn.com privateinternetaccess.com",
    "Ads & trackers": "doubleclick.net googlesyndication.com googleadservices.com adnxs.com facebook.net scorecardresearch.com "
                      "taboola.com outbrain.com criteo.com",
}
_CAT = {d: c for c, ds in CATEGORIES.items() for d in ds.split()}


def base_domain(name: str) -> str:
    """'www.m.example.co.tz.' -> 'example.co.tz'. Returns '' for names we do not keep."""
    n = (name or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(n) or n.endswith(SKIP_SUFFIX):
        return ""
    labels = n.split(".")
    keep = 3 if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2 else 2
    return ".".join(labels[-keep:])


def category(domain: str) -> str:
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        c = _CAT.get(".".join(labels[i:]))
        if c:
            return c
    return "Other"


# --------------------------------------------------------------------------- token (router -> Hubs)
def _token_path(site_id: str):
    return core.site_dir(site_id) / "db" / TOKEN_FILE  # the admin container only mounts db/


def token(site_id: str, create: bool = True) -> str:
    p = _token_path(site_id)
    if p.exists():
        return p.read_text().strip()
    if not create:
        return ""
    t = secrets.token_urlsafe(24)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, t.encode())
    os.close(fd)
    return t


def rotate_token(site_id: str) -> str:
    p = _token_path(site_id)
    if p.exists():
        p.unlink()
    return token(site_id)


def token_ok(site_id: str, given: str) -> bool:
    want = token(site_id, create=False)
    return bool(want) and hmac.compare_digest(want.encode(), (given or "").encode())


# --------------------------------------------------------------------------- ingest
def _day(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime((ts or time.time()) + 3 * 3600))  # Africa/Dar_es_Salaam


def ingest(site_id: str, body: str, ts: float | None = None) -> dict:
    """Lines: '<client-ip> <domain> [count]'. Maps the IP to the person signed in on it, keeps base-domain counts."""
    day, con = _day(ts), core.site_db(site_id)
    now = int(ts or time.time())
    cache: dict[str, str] = {}
    agg: dict[tuple[str, str], int] = {}
    seen = skipped = 0
    for line in body.splitlines()[:20000]:
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            ip = str(ipaddress.ip_address(parts[0]))
            n = max(1, min(100000, int(parts[2]))) if len(parts) > 2 else 1
        except ValueError:
            skipped += 1
            continue
        dom = base_domain(parts[1])
        if not dom:
            skipped += 1
            continue
        if ip not in cache:
            r = con.execute("SELECT username FROM radacct WHERE framedipaddress=? AND CAST(acctstarttime AS INTEGER) <= ? "
                            "AND (acctstoptime IS NULL OR CAST(acctstoptime AS INTEGER) >= ? - 300) "
                            "ORDER BY acctstarttime DESC LIMIT 1", (ip, now, now)).fetchone()
            cache[ip] = r[0] if r else UNKNOWN_USER
        k = (cache[ip], dom)
        agg[k] = agg.get(k, 0) + n
        seen += 1
    with core.tx(con):
        for (u, dom), n in agg.items():
            con.execute("INSERT INTO hubs_dnsdaily(day, username, domain, category, hits) VALUES (?,?,?,?,?) "
                        "ON CONFLICT(day, username, domain) DO UPDATE SET hits = hits + excluded.hits",
                        (day, u, dom, category(dom), n))
    con.close()
    return {"lines": seen, "skipped": skipped, "pairs": len(agg)}


# --------------------------------------------------------------------------- reports
def _where(days: int, user: str, cat: str):
    q, a = "day >= date('now', '+3 hours', ?)", [f"-{max(1, days) - 1} days"]
    if user:
        q += " AND username=?"
        a.append(user)
    if cat:
        q += " AND category=?"
        a.append(cat)
    return q, a


def summary(site_id: str, days: int = 7, user: str = "", cat: str = "") -> dict:
    con = core.site_db(site_id)
    q, a = _where(days, user, cat)
    rows = lambda sql, extra=(): [dict(r) for r in con.execute(sql, [*a, *extra])]  # noqa: E731
    out = {
        "categories": rows(f"SELECT category, SUM(hits) AS hits, COUNT(DISTINCT domain) AS domains, COUNT(DISTINCT username) AS users "
                           f"FROM hubs_dnsdaily WHERE {q} GROUP BY category ORDER BY hits DESC"),
        "domains": rows(f"SELECT domain, category, SUM(hits) AS hits, COUNT(DISTINCT username) AS users FROM hubs_dnsdaily "
                        f"WHERE {q} GROUP BY domain ORDER BY hits DESC LIMIT 50"),
        "users": rows(f"SELECT username, SUM(hits) AS hits, COUNT(DISTINCT domain) AS domains FROM hubs_dnsdaily "
                      f"WHERE {q} GROUP BY username ORDER BY hits DESC LIMIT 50"),
        "days_stored": con.execute("SELECT COUNT(DISTINCT day) FROM hubs_dnsdaily").fetchone()[0],
    }
    con.close()
    return out


def export_csv(site_id: str, days: int = 90, user: str = "", cat: str = "") -> str:
    con = core.site_db(site_id)
    q, a = _where(days, user, cat)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["day", "username", "domain", "category", "lookups"])
    for r in con.execute(f"SELECT day, username, domain, category, hits FROM hubs_dnsdaily WHERE {q} ORDER BY day, username, hits DESC", a):
        w.writerow([("'" + v) if isinstance(v, str) and v and v[0] in "=+-@" else v for v in r])
    con.close()
    return buf.getvalue()


def day_csv(site_id: str, day: str) -> str:
    """One finished day for the off-server backup (not formula-escaped: it is data, not a spreadsheet hand-out)."""
    con = core.site_db(site_id)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["day", "username", "domain", "category", "lookups"])
    for r in con.execute("SELECT day, username, domain, category, hits FROM hubs_dnsdaily WHERE day=? ORDER BY username, hits DESC", (day,)):
        w.writerow(list(r))
    con.close()
    return buf.getvalue()


def finished_days(site_id: str) -> list[str]:
    con = core.site_db(site_id)
    rows = [r[0] for r in con.execute("SELECT DISTINCT day FROM hubs_dnsdaily WHERE day < ? ORDER BY day", (_day(),))]
    con.close()
    return rows


# --------------------------------------------------------------------------- router script
DOH_HOSTS = ("dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com",
             "dns.nextdns.io", "dns.adguard.com", "doh.dns.sb", "dns.cloudflare.com", "chrome.cloudflare-dns.com",
             "doh.cleanbrowsing.org", "dns.google.com")


def router_script(site: dict, public_base: str, lan_if: str = "bridge", wan_if: str = "ether1") -> str:
    """RouterOS 7 commands: force client DNS through the router, block DNS-over-TLS/HTTPS, and send DNS lookups to Hubs."""
    sid = site["id"]
    tok = token(sid)
    url = f"{public_base}/p/{sid}/dnslog"
    doh = "\n".join(f':if ([:len [/ip firewall address-list find list=hubs-doh address="{h}"]] = 0) do={{ '
                    f'/ip firewall address-list add list=hubs-doh address={h} comment="hubs: DoH" }}' for h in DOH_HOSTS)
    return f"""# Insider Hubs: force DNS through the router + browsing log for {site['name']} ({sid}).
# CONTAINS THIS SITE'S LOG TOKEN. Do not paste in chat or commit.
# Open Safe Mode (Ctrl+X) first. Check the two interface names below match your router (/interface print; LAN = the interface holding 192.168.88.1).
:local lanIf "{lan_if}"
:local wanIf "{wan_if}"
:local routerIp [:pick [/ip address get [find where interface=$lanIf] address] 0 [:find [/ip address get [find where interface=$lanIf] address] "/"]]

# 1. The router answers DNS for everyone on the LAN; upstream resolvers are the router's choice.
/ip dns set allow-remote-requests=yes servers=1.1.1.1,9.9.9.9
# Do not let the outside world use the router as a resolver:
:if ([:len [/ip firewall filter find where comment="hubs: no open resolver"]] = 0) do={{
  /ip firewall filter add chain=input protocol=udp dst-port=53 in-interface=$wanIf action=drop comment="hubs: no open resolver" place-before=0
  /ip firewall filter add chain=input protocol=tcp dst-port=53 in-interface=$wanIf action=drop comment="hubs: no open resolver (tcp)" place-before=0 }}

# 2. Anything a device sends to another DNS server is redirected to the router.
:if ([:len [/ip firewall nat find where comment="hubs: force dns udp"]] = 0) do={{
  /ip firewall nat add chain=dstnat in-interface=$lanIf protocol=udp dst-port=53 dst-address=!$routerIp action=redirect to-ports=53 comment="hubs: force dns udp" place-before=0
  /ip firewall nat add chain=dstnat in-interface=$lanIf protocol=tcp dst-port=53 dst-address=!$routerIp action=redirect to-ports=53 comment="hubs: force dns tcp" place-before=0 }}

# 3. Block encrypted DNS that would bypass step 2: DNS-over-TLS (853) and the well-known DNS-over-HTTPS servers.
{doh}
:if ([:len [/ip firewall filter find where comment="hubs: block dot"]] = 0) do={{
  /ip firewall filter add chain=forward in-interface=$lanIf protocol=tcp dst-port=853 action=reject reject-with=icmp-admin-prohibited comment="hubs: block dot" place-before=0
  /ip firewall filter add chain=forward in-interface=$lanIf protocol=tcp dst-port=443 dst-address-list=hubs-doh action=reject reject-with=icmp-admin-prohibited comment="hubs: block doh" place-before=0
  /ip firewall filter add chain=forward in-interface=$lanIf protocol=udp dst-port=443 dst-address-list=hubs-doh action=drop comment="hubs: block doh quic" place-before=0 }}
# Let hosts on the walled garden still resolve:
/ip dns cache flush

# 4. Log DNS lookups, then send them to Hubs every 2 minutes (domain + device address only).
/system logging action set memory memory-lines=6000
:if ([:len [/system logging find where topics="dns" and action=memory]] = 0) do={{ /system logging add topics=dns action=memory }}
/system script remove [find name=hubs-dnslog]
/system script add name=hubs-dnslog policy=read,write,test,policy source={{
:local url "{url}"
:local tok "{tok}"
:local seen [:toarray ""]
:local out ""
:local sent 0
:local items [/log find where topics~"dns"]
:foreach l in=$items do={{
  :local m [/log get $l message]
  :if ([:pick $m 0 11] = "query from ") do={{
    :local colon [:find $m ":" 11]
    :local ip [:pick $m 11 $colon]
    :local hash [:find $m "#"]
    :if ([:typeof $hash] = "num") do={{
      :local rest [:pick $m $hash [:len $m]]
      :local sp [:find $rest " "]
      :local dom [:pick $rest ($sp + 1) [:len $rest]]
      :local sp2 [:find $dom " "]
      :if ([:typeof $sp2] = "num") do={{ :set dom [:pick $dom 0 $sp2] }}
      :local k ($ip . " " . $dom)
      :if ([:typeof ($seen->$k)] = "nothing") do={{ :set ($seen->$k) 1 }} else={{ :set ($seen->$k) (($seen->$k) + 1) }}
    }}
  }}
}}
:local ok true
:foreach k,v in=$seen do={{
  :set out ($out . $k . " " . $v . "\\n")
  :if ([:len $out] > 3000) do={{
    :do {{ /tool fetch url=$url http-method=post http-data=$out http-header-field=("X-Hubs-Token: " . $tok) output=none }} on-error={{ :set ok false }}
    :set out ""
  }}
}}
:if ([:len $out] > 0) do={{
  :do {{ /tool fetch url=$url http-method=post http-data=$out http-header-field=("X-Hubs-Token: " . $tok) output=none }} on-error={{ :set ok false }}
}}
# Empty the log buffer only when everything was delivered.
:if ($ok) do={{ /system logging action set memory memory-lines=1; /system logging action set memory memory-lines=6000 }}
}}
/system scheduler remove [find name=hubs-dnslog]
/system scheduler add name=hubs-dnslog interval=2m on-event="/system script run hubs-dnslog" comment="hubs: send DNS log"

# Check: a device pointed at 8.8.8.8 must still resolve (via the router), and this should list a few lookups:
#   /log print where topics~"dns"
# Undo everything: /ip firewall nat remove [find comment~"hubs: force dns"]; /ip firewall filter remove [find comment~"hubs: block d"]
#   /system scheduler remove hubs-dnslog; /system logging remove [find topics=dns]
"""
