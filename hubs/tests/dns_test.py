"""Browsing log: parsing, categories, ingest by IP, retention, token, router script, CSV, R2 key naming (no network)."""
import os, sys, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["HUBS_VAR"] = tempfile.mkdtemp()
from hubsctl import core, dnslog, r2  # noqa: E402
bad = 0
def check(name, cond):
    global bad
    print(("PASS  " if cond else "FAIL  ") + name); bad += (not cond)
check("base domain strips subdomains and the trailing dot", dnslog.base_domain("www.m.Facebook.com.") == "facebook.com")
check("co.tz style suffix keeps three labels", dnslog.base_domain("mail.example.co.tz") == "example.co.tz")
check("reverse and local names are dropped", dnslog.base_domain("4.3.2.1.in-addr.arpa") == "" and dnslog.base_domain("printer.local") == "")
check("junk is dropped", dnslog.base_domain("a b") == "" and dnslog.base_domain("<script>.com") == "")
check("categories: social, vpn, unknown", dnslog.category("fbcdn.net") == "Social" and dnslog.category("nordvpn.com") == "VPN & proxy" and dnslog.category("example.org") == "Other")
sid = "t1"
core.private_dir(core.site_dir(sid)); core.site_db(sid, create=True).close()
con = core.site_db(sid); now = int(time.time())
with core.tx(con):
    con.execute("INSERT INTO radacct (acctsessionid, acctuniqueid, username, nasipaddress, acctstarttime, framedipaddress) VALUES ('s','u1','alice','10.8.0.13',?, '192.168.88.10')", (now - 600,))
con.close()
r = dnslog.ingest(sid, "192.168.88.10 www.facebook.com. 3\n192.168.88.10 x.facebook.com\n192.168.88.77 news.bbc.co.uk 2\nbad line\n192.168.88.10 1.0.0.10.in-addr.arpa 4\n999.1.1.1 a.com\n")
check("ingest counts pairs and skips junk", r["pairs"] == 2)
s = dnslog.summary(sid, 1)
users = {u["username"]: u["hits"] for u in s["users"]}
check("known IP maps to its signed-in person, unknown to (unknown)", users.get("alice") == 4 and users.get(dnslog.UNKNOWN_USER) == 2)
check("categories summed", {c["category"]: c["hits"] for c in s["categories"]}.get("Social") == 4)
dnslog.ingest(sid, "192.168.88.10 www.facebook.com 1\n")
check("repeat uploads add up (no duplicate rows)", {d["domain"]: d["hits"] for d in dnslog.summary(sid, 1, "alice")["domains"]}["facebook.com"] == 5)
check("CSV has header and rows", dnslog.export_csv(sid).splitlines()[0] == "day,username,domain,category,lookups" and "alice,facebook.com,Social,5" in dnslog.export_csv(sid))
con = core.site_db(sid)
with core.tx(con):
    con.execute("INSERT INTO hubs_dnsdaily VALUES (date('now','+3 hours','-91 days'),'alice','old.com','Other',1)")
    con.execute("INSERT INTO hubs_dnsdaily VALUES (date('now','+3 hours','-89 days'),'alice','new.com','Other',1)")
con.close()
core.prune(sid, 90, 400)
con = core.site_db(sid); left = {r[0] for r in con.execute("SELECT domain FROM hubs_dnsdaily")}; con.close()
check("90-day retention deletes only older rows", "old.com" not in left and "new.com" in left and "facebook.com" in left)
t = dnslog.token(sid)
check("token stable, checked in constant time, rotates", dnslog.token(sid) == t and dnslog.token_ok(sid, t) and not dnslog.token_ok(sid, "x") and dnslog.rotate_token(sid) != t)
sc = dnslog.router_script({"id": sid, "name": "Test"}, "https://hubs.example")
check("router script forces DNS, blocks DoT/DoH, posts with the token", "hubs: force dns udp" in sc and "dst-port=853" in sc and "hubs-doh" in sc
      and "https://hubs.example/p/t1/dnslog" in sc and dnslog.token(sid) in sc and "X-Hubs-Token" in sc)
check("script braces balance", sc.count("{") == sc.count("}"))
check("r2 not configured by default", not r2.configured())
sys.exit(1 if bad else 0)
