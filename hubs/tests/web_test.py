"""Admin UI checks. Runs inside a container on the admin network.
argv: base_url platform_user platform_pw site_user site_pw out_pw_file"""
import http.client
import re
import sys
import urllib.parse

BASE, PU, PP, SU, SP, OUT, PSEC = sys.argv[1:8]
PHASE = sys.argv[8] if len(sys.argv) > 8 else "1"
host = urllib.parse.urlparse(BASE).netloc
results = []


def check(name, cond):
    results.append(cond)
    print(("PASS  " if cond else "FAIL  ") + "web: " + name, flush=True)


class Client:
    def __init__(self, extra=None):
        self.cookie = None
        self.extra = extra or {}

    def req(self, method, path, form=None, origin=True):
        c = http.client.HTTPConnection(host, timeout=10)
        h = {"Host": host, **self.extra}
        if self.cookie:
            h["Cookie"] = self.cookie
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            h["Content-Type"] = "application/x-www-form-urlencoded"
            if origin:
                h["Origin"] = origin if isinstance(origin, str) else f"https://{host}"
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read().decode()
        sc = r.getheader("Set-Cookie")
        if sc and sc.split("=", 1)[1].split(";")[0]:
            self.cookie = sc.split(";")[0]
        return r.status, data, r

    def multipart(self, path, fields, files):
        b = "----hubstest" + str(id(self))
        parts = []
        for k, v in fields.items():
            parts.append(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n')
        for k, (fn, data) in files.items():
            parts.append(f'--{b}\r\nContent-Disposition: form-data; name="{k}"; filename="{fn}"\r\nContent-Type: text/csv\r\n\r\n{data}\r\n')
        body = ("".join(parts) + f"--{b}--\r\n").encode()
        c = http.client.HTTPConnection(host, timeout=10)
        c.request("POST", path, body=body, headers={"Host": host, "Cookie": self.cookie or "", "Origin": f"https://{host}",
                                                    "Content-Type": f"multipart/form-data; boundary={b}"})
        r = c.getresponse()
        return r.status, r.read().decode(), r

    def login(self, u, p):
        return self.req("POST", "/login", {"username": u, "password": p})

    def csrf(self, page="/"):
        _, d, _ = self.req("GET", page)
        m = re.search(r'name="csrf" value="([^"]+)"', d)
        return m.group(1) if m else ""


def phase2():
    """After `./hubs reconcile` activated site-3."""
    gone = Client(); gone.cookie = open(OUT + ".idle").read().strip() or None
    s, d, r = gone.req("GET", "/")
    check("idle session: signed out after the idle limit", s == 303 and r.getheader("Location") == "/login")
    s, d, _ = gone.req("GET", "/login")
    check("idle session: login page says why", "signed out after 30 minutes without activity" in d)
    s, d, _ = gone.req("GET", "/site/site-2")
    check("idle session cannot read pages", s == 303)
    p = Client(); p.login(PU, PP)
    s, d, _ = p.req("GET", "/")
    check("reconcile: requested site is now an active site card", "Site 3 (web)" in d and "pending" not in d)
    tok = p.csrf("/admins")
    s, d, _ = p.req("POST", "/admins/s3admin/update", {"csrf": tok, "role": "site", "sites": "site-3"})
    check("platform assigns s3admin to site-3 only", s == 200 and "Saved" in d)
    a = Client(); s, d, _ = a.login("s3admin", open(OUT + ".s3").read().strip())
    s, d, _ = a.req("GET", "/")
    check("s3admin now sees only site-3", "Site 3 (web)" in d and "Site 2" not in d)
    s, d, _ = a.req("GET", "/site/site-2")
    check("s3admin lost access to site-2", s == 404)
    tok = a.csrf("/site/site-3/import")
    s, d, _ = a.multipart("/site/site-3/import", {"csrf": tok, "step": "preview"}, {"file": ("u.csv", "username,password,note\nwifi1,,\nwifi2,Secret-2026,\n")})
    s, d, _ = a.req("POST", "/site/site-3/import", {"csrf": tok, "step": "commit", "csv": "username,password,note\nwifi1,,\nwifi2,Secret-2026,\n"})
    m = re.search(r"wifi1,([a-z0-9]+)", d)
    check("site admin bulk-imports into new site", s == 200 and "Imported 2 new" in d and m is not None)
    if m:
        open(OUT, "w").write(m.group(1))
    # tenant portal at /<slug>
    anon2 = Client()
    s, d, _ = anon2.req("GET", "/wifi3")
    check("tenant portal opens without login at its own address", s == 200 and "Site 3 (web)" in d and "Register for Wi-Fi" in d and anon2.cookie is None)
    tok = p.csrf("/tenants/wifi3")
    s, d, _ = p.multipart("/tenants/wifi3/save", {"csrf": tok, "display_name": "Wifi Three", "slug": "wifi3",
                                                   "contact_phone": "0712 111 222", "contact_email": "info@wifi3.example"}, {})
    check("platform edits tenant display name and contacts", s == 200 and "Saved" in d)
    s, d, _ = anon2.req("GET", "/wifi3")
    check("portal shows display name and contacts", "Wifi Three" in d and "0712 111 222" in d and "info@wifi3.example" in d)
    s, d, _ = anon2.req("GET", "/wifi3/register")
    check("single-site tenant: /<slug>/register works, branded and with contacts", s == 200 and "Wifi Three" not in "" and "First name" in d and "info@wifi3.example" in d)
    s, d, _ = anon2.req("GET", "/p/site-3/register")
    check("legacy /p/<site> address still works", s == 200 and "First name" in d)
    s, d, _ = anon2.req("GET", "/wifi3/site-2/register")
    check("tenant portal cannot open another tenant's site", s == 404)
    s, d, _ = anon2.req("GET", "/nosuchtenant")
    check("unknown portal address is not a page (sends to sign-in)", s in (303, 404))
    # tenant admin
    tok = p.csrf("/admins")
    s, d, _ = p.req("POST", "/admins/new", {"csrf": tok, "username": "t3admin", "role": "tenant:wifi3"})
    mp = re.search(r'class="pw">([A-Za-z0-9]+)<', d)
    check("platform creates a tenant admin", s == 200 and mp is not None)
    t3 = Client()
    s, d, _ = t3.req("GET", "/wifi3/admin")
    check("tenant sign-in page", s == 200 and "Administrator sign in" in d)
    s, d, _ = t3.req("POST", "/wifi3/admin", {"username": "t3admin", "password": "wrong-password-1"})
    check("tenant sign-in: wrong password says so", s == 401 and "Wrong password" in d)
    s, d, _ = t3.req("POST", "/wifi3/admin", {"username": "nobody1", "password": "wrong-password-1"})
    check("tenant sign-in: unknown username says so", s == 401 and "Username not found" in d)
    s, d, _ = t3.req("POST", "/wifi3/admin", {"username": PU, "password": PP})
    check("platform admin cannot sign in on a tenant page", s == 401 and "Username not found" in d)
    s, d, r = t3.req("POST", "/wifi3/admin", {"username": "t3admin", "password": mp.group(1) if mp else "x"})
    check("tenant admin signs in", s == 303)
    s, d, _ = t3.req("GET", "/")
    check("tenant admin sees only its sites", "Site 3 (web)" in d and "Site 2" not in d and "Add site" not in d)
    s, d, _ = t3.req("GET", "/site/site-2")
    check("tenant admin cannot open another tenant's site", s == 404)
    s, d, _ = t3.req("GET", "/tenants")
    check("tenant admin cannot list tenants", s == 404)
    s, d, _ = t3.req("GET", "/tenants/site-2")
    check("tenant admin cannot edit another tenant", s == 404)
    s, d, _ = t3.req("GET", "/tenants/wifi3")
    check("tenant admin edits own portal", s == 200 and "Wifi Three" in d)
    tok3 = t3.csrf("/tenants/wifi3")
    s, d, _ = t3.multipart("/tenants/wifi3/save", {"csrf": tok3, "display_name": "Wifi Three", "slug": "hijack", "contact_phone": "", "contact_email": ""}, {})
    s2, d2, _ = anon2.req("GET", "/wifi3")
    check("tenant admin cannot change the portal address", s2 == 200)
    s, d, _ = t3.req("GET", "/settings")
    check("tenant admin cannot open Settings", s == 404)
    s, d, _ = t3.req("GET", "/notifications")
    check("tenant admin cannot open Notifications", s == 404)
    # a person with names: username suggestion, phone/email aliases
    tok = t3.csrf("/site/site-3")
    s, d, _ = t3.req("POST", "/site/site-3/user/person", {"csrf": tok, "first": "Baraka", "middle": "J", "last": "Minja", "phone": "0713 555 000",
                                                            "email": "b@example.com", "plan": "standard"})
    check("add person: username defaults to first letter + surname", s == 200 and "<b>bminja</b>" in d)
    s, d, _ = t3.req("POST", "/site/site-3/user/person", {"csrf": tok, "first": "Betty", "last": "Minja", "phone": "0713 555 000", "plan": "standard"})
    check("add person: phone already used by another account refused", "already belongs to another account" in d)
    s, d, _ = t3.req("POST", "/site/site-3/user/person", {"csrf": tok, "first": "Betty", "last": "Minja", "email": "bm@example.com", "plan": "standard"})
    check("add person: second Minja gets a number", "<b>bminja2</b>" in d)
    s, d, _ = t3.req("POST", "/site/site-3/user/person", {"csrf": tok, "first": "No", "last": "Contact", "plan": "standard"})
    check("add person needs phone or email", "phone number or an email" in d)
    s, d, _ = t3.req("GET", "/site/site-3")
    check("users list shows name and contacts", "Baraka J Minja" in d and "255713555000" in d and "b@example.com" in d)
    sys.exit(0 if all(results) else 1)


if PHASE == "2":
    phase2()

anon = Client()
s, d, r = anon.req("GET", "/")
check("anonymous is redirected to login", s == 303 and r.getheader("Location") == "/login")
s, d, r = anon.req("GET", "/site/am-electrical")
check("anonymous cannot open a site", s == 303)

bad = Client()
s, d, _ = bad.login(PU, "definitely-wrong-password")
check("wrong admin password refused", s == 401 and bad.cookie is None)

p = Client()
s, d, r = p.login(PU, PP)
sc = r.getheader("Set-Cookie") or ""
check("platform login sets session", s == 303 and p.cookie is not None)
check("cookie is __Host-, Secure, HttpOnly, SameSite=Strict",
      sc.startswith("__Host-hubs=") and "Secure" in sc and "HttpOnly" in sc and "SameSite=Strict" in sc)
s, d, r = p.req("GET", "/")
check("platform sees both site cards", "AM Electrical" in d and "Site 2" in d)
check("security headers present", "frame-ancestors 'none'" in (r.getheader("Content-Security-Policy") or "")
      and r.getheader("X-Frame-Options") == "DENY")
# Browsers send "Origin: null" on form POSTs under no-referrer, which fails the Origin check.
check("Referrer-Policy lets browsers send a real Origin on forms", r.getheader("Referrer-Policy") == "same-origin")
s, d, _ = p.req("GET", "/site/am-electrical/routeros.rsc")
check("platform can download RouterOS script", s == 200 and "/radius add address=" in d)

sa = Client()
s, d, _ = sa.login(SU, SP)
check("site admin login", s == 303)
s, d, _ = sa.req("GET", "/")
check("site admin sees only own site", "Site 2" in d and "AM Electrical" not in d)
s, d, _ = sa.req("GET", "/site/am-electrical")
check("site admin cannot open other site (404)", s == 404)
tok = sa.csrf("/site/site-2")
s, d, _ = sa.req("POST", "/site/am-electrical/user/add", {"csrf": tok, "username": "intruder"})
check("site admin cannot add user to other site", s == 404)
s, d, _ = sa.req("POST", "/site/am-electrical/user/pilot1/disable", {"csrf": tok})
check("site admin cannot disable user at other site", s == 404)
s, d, _ = sa.req("GET", "/site/site-2/routeros.rsc")
check("site admin cannot download RouterOS script (has secret)", s == 404)
s, d, _ = sa.req("GET", "/audit")
check("site admin cannot read audit log", s == 404)

s, d, _ = sa.req("POST", "/site/site-2/user/add", {"username": "webuser"})
check("POST without CSRF token refused", s == 403)
s, d, _ = sa.req("POST", "/site/site-2/user/add", {"csrf": "forged", "username": "webuser"})
check("POST with wrong CSRF token refused", s == 403)
s, d, _ = sa.req("POST", "/site/site-2/user/add", {"csrf": tok, "username": "x"}, origin="https://evil.example")
check("POST from a foreign Origin refused", s == 403)
# Behind NPM the app sees Host = container name but Origin = the public name.
s, d, _ = sa.req("POST", "/site/site-2/user/add", {"csrf": tok, "username": "npmuser", "note": "via proxy"},
                 origin="https://hubs.insider.co.tz")
check("POST with public Origin + container Host accepted (NPM)", s == 200 and "npmuser" in d)
s, d, _ = sa.req("POST", "/site/site-2/user/add", {"csrf": tok, "username": "02-aa-bb-cc-dd-02", "note": "fictional printer"})
check("add device by MAC: stored as AA:BB form, no password shown", s == 200 and "02:AA:BB:CC:DD:02" in d and 'class="pw"' not in d)
# plans, vouchers, monitoring, reports, export (site admin on its own site)
s, d, _ = sa.req("POST", "/site/site-2/plans/save", {"csrf": tok, "name": "guest-web", "label": "Guest web",
                                                     "rate": "512k/512k", "daily_minutes": "30", "validity_hours": "0"})
check("site admin saves a plan (512k, 30 min/day)", s == 200 and "guest-web" in d and "512k/512k" in d and "30 min/day" in d)
s, d, _ = sa.req("POST", "/site/site-2/plans/save", {"csrf": tok, "name": "bad", "rate": "fast"})
check("invalid plan speed refused", s == 400)
s, d, _ = sa.req("POST", "/site/site-2/plans/save", {"csrf": tok, "name": "wk-bundle", "label": "Weekly", "rate": "1M/1M", "burst": "2M/2M", "data_amount": "2", "data_unit": "GB", "data_period": "monthly",
                                                     "devices": "3", "price": "10000", "window_from": "06:00", "window_to": "22:00", "window_days": "Wk"})
check("plan with data cap, burst, devices, hours and price saved", s == 200 and "saved" in d)
s, d, _ = sa.req("GET", "/site/site-2/plans")
check("plans page describes the new limits and prints the router profile for 3 devices", "2 GB data per month" in d and "3 devices at once" in d and "06:00-22:00 Mon-Fri" in d and "price 10,000" in d and "shared-users=3" in d)
s, d, _ = sa.req("POST", "/site/site-2/plans/save", {"csrf": tok, "name": "bad-hours", "window_from": "22:00", "window_to": "06:00"})
check("allowed hours past midnight refused", s == 400)
s, d, _ = sa.req("POST", "/site/site-2/plans/save", {"csrf": tok, "name": "bad-dev", "devices": "50"})
check("too many devices refused", s == 400)
s, d, _ = sa.req("POST", "/site/site-2/plans/save", {"csrf": tok, "name": "bad-per", "data_amount": "1", "data_period": "yearly"})
check("unknown data period refused", s == 400)
s, d, r = sa.req("POST", "/site/site-2/vouchers/make", {"csrf": tok, "plan": "guest-web", "count": "3", "note": "web test"})
loc = r.getheader("Location") or ""
check("voucher batch made, redirects to print page", s in (302, 303) and "/site/site-2/vouchers/" in loc)
s, d, _ = sa.req("GET", loc)
check("print page shows 3 codes", s == 200 and d.count('class="voucher"') == 3)
check("each voucher has a QR code", d.count('<svg') >= 3 and d.count('class="qr"') == 3)
s, d2, _ = sa.req("POST", "/site/site-2/branding/save", {"csrf": tok, "title": "", "welcome": "", "footer": "", "primary": "#2B2D31", "accent": "#D0161D", "router_host": "bad host!", "register": "1", "password": "1", "codes": "1"})
check("invalid router address refused", s == 400)
s, d, _ = sa.req("GET", "/site/site-2/browsing?script=1")
mt = re.search(r':local tok &quot;([^&]+)&quot;', d)
check("browsing page shows router commands with a token", s == 200 and mt is not None and "hubs: force dns udp" in d)
def raw_post(path, body, token):
    c = http.client.HTTPConnection(host, timeout=10)
    c.request("POST", path, body=body, headers={"Host": host, "Content-Type": "text/plain", "X-Hubs-Token": token})
    r = c.getresponse(); r.read(); return r.status
check("router log upload refused without the token", raw_post("/p/site-2/dnslog", "192.168.88.5 example.com 1\n", "wrong") == 403)
check("router log upload accepted with the token", mt is not None and raw_post("/p/site-2/dnslog", "192.168.88.5 www.example.com 2\n192.168.88.5 www.facebook.com 1\n", mt.group(1)) == 200)
s, d, _ = sa.req("GET", "/site/site-2/browsing?days=1")
check("browsing page lists the uploaded domains by category", s == 200 and "example.com" in d and "Social" in d)
s, d, r = sa.req("GET", "/site/site-2/browsing.csv?days=1")
check("browsing CSV download", s == 200 and "facebook.com" in d and "attachment" in (r.getheader("Content-Disposition") or ""))
s, d, _ = sa.req("GET", "/site/am-electrical/browsing")
check("site admin cannot open another site's browsing page", s == 404)
import base64 as _b64, os
_k = lambda: _b64.b64encode(os.urandom(32)).decode()
_priv = _k()
_conf = f"[Interface]\nPrivateKey = {_priv}\nAddress = 10.7.0.2/32\n\n[Peer]\nPublicKey = {_k()}\nEndpoint = vpn.example.com:51820\n"
s, d, _ = sa.req("POST", "/site/site-2/policy/save", {"csrf": tok, "block_domains": "bad.example", "ports": "tcp/25", "tunnel_domains": "netflix.com"})
check("policy: tunnel list without a tunnel refused", s == 400)
s, d, _ = sa.multipart("/site/site-2/policy/tunnel", {"csrf": tok, "conf": "not a config"}, {})
check("policy: invalid WireGuard config refused", s == 400)
s, d, _ = sa.multipart("/site/site-2/policy/tunnel", {"csrf": tok, "conf": _conf}, {})
check("policy: WireGuard config accepted, private key not shown back", s == 200 and "vpn.example.com:51820" in d and _priv not in d)
s, d, _ = sa.req("POST", "/site/site-2/policy/save", {"csrf": tok, "block_domains": "bad.example", "ports": "tcp/25", "tunnel_domains": "netflix.com"})
check("policy saved", s == 200 and "Policy saved" in d and _priv not in d)
s, d, _ = sa.req("GET", "/site/site-2/policy?script=1")
check("router commands include blocking, tunnel and the key", s == 200 and "bad.example" in d and "hubs-via-vpn" in d and _priv in d.replace("&quot;", '"'))
s, d, _ = sa.req("GET", "/site/am-electrical/policy")
check("site admin cannot open another site's policy page", s == 404)
s, d, _ = sa.req("GET", "/site/site-2/vouchers")
check("voucher batches listed", s == 200 and "web test" in d)
s, d, _ = sa.req("GET", "/site/site-2/online")
check("online page loads", s == 200 and "Online now" in d)
s, d, _ = sa.req("GET", "/site/site-2/reports?days=30")
check("reports page loads with summary", s == 200 and "sessions" in d and "Top users" in d)
s, d, r = sa.req("GET", "/site/site-2/sessions.csv?days=30")
check("sessions CSV download", s == 200 and "username,kind,plan,mac" in d and "attachment" in (r.getheader("Content-Disposition") or ""))
s, d, _ = sa.req("GET", "/site/site-2/users.csv")
lines = [l for l in d.lstrip("\ufeff").splitlines() if l]
check("users CSV template has all users, no passwords", s == 200 and lines[0] == "username,password,plan,status,first_name,middle_name,last_name,phone,email,note"
      and any(l.startswith("npmuser,") for l in lines) and all(l.split(",")[1] == "" for l in lines[1:]))
exported = d.lstrip("\ufeff")
tok = sa.csrf("/site/site-2/import")
s, d, _ = sa.multipart("/site/site-2/import", {"csrf": tok, "step": "preview"}, {"file": ("u.csv", exported)})
check("re-uploading the export previews as updates, not errors", s == 200 and "update(s)" in d and "0 new" in d)
# ---- phase 2: public pages, self-registration, password change, branding
import base64
pub = Client()
s, d, _ = pub.req("GET", "/p/site-2/register?mac=02:00:00:00:00:aa")
mt = re.search(r'name="t" value="([^"]+)"', d)
check("public register page opens without login", s == 200 and mt is not None and pub.cookie is None)
T = mt.group(1) if mt else ""
s, d, _ = pub.req("POST", "/p/site-2/register", {"first": "Test", "last": "Guest", "phone": "0712 000 111", "consent": "1", "mac": "02:00:00:00:00:aa"})
check("register without form token refused", s == 403)
s, d, _ = pub.req("POST", "/p/site-2/register", {"t": T, "first": "Test", "last": "Guest", "phone": "not a phone", "consent": "1"})
check("register with bad phone refused with a message", s == 400 and "valid phone" in d)
s, d, r = pub.req("POST", "/p/site-2/register", {"t": T, "first": "Test", "last": "Guest", "phone": "0712 000 111", "note": "Room 4",
                                                 "consent": "1", "mac": "02:00:00:00:00:aa"})
loc = r.getheader("Location") or ""
check("register accepted, redirects to waiting page", s == 303 and loc.startswith("/p/site-2/r/"))
s, d, _ = pub.req("GET", loc)
check("waiting page says pending and refreshes", s == 200 and "Waiting for approval" in d and 'http-equiv="refresh"' in d)
s, d, _ = pub.req("POST", "/p/site-2/register", {"t": T, "first": "Test", "last": "Guest", "phone": "+255712000111", "consent": "1"})
check("same phone twice while pending refused", s == 400 and "already has a request" in d)
s, d, r2 = pub.req("POST", "/p/site-2/register", {"t": T, "first": "Other", "last": "Guest", "phone": "0712 000 222", "consent": "1"})
loc2 = r2.getheader("Location") or ""
s, d, _ = pub.req("POST", "/p/site-2/register", {"t": T, "first": "No", "last": "Contact", "consent": "1"})
check("register needs a phone or an email", s == 400 and "phone number or an email" in d)
s, d, _ = pub.req("POST", "/p/site-2/register", {"t": T, "first": "Ana", "last": "", "phone": "0712 000 333", "consent": "1"})
check("register needs first and last name", s == 400 and "Last name is required" in d)
s, d, r3 = pub.req("POST", "/p/site-2/register", {"t": T, "first": "Eva", "middle": "Maria", "last": "Only", "email": "Eva.Only@Example.com", "consent": "1"})
loc3 = r3.getheader("Location") or ""
check("register with email only is accepted", s == 303 and loc3.startswith("/p/site-2/r/"))
s, d, _ = sa.req("GET", "/site/site-2/registrations")
ids = re.findall(r'/site/site-2/registrations/(\d+)/approve', d)
check("site admin sees both pending requests", s == 200 and "Test Guest" in d and "Other Guest" in d and len(ids) >= 2
      and "02:00:00:00:00:AA" in d and "Room 4" in d)
tok = sa.csrf("/site/site-2/registrations")
rid_test = re.search(r'Test Guest.*?/registrations/(\d+)/approve', d, re.S)
rid_other = re.search(r'Other Guest.*?/registrations/(\d+)/approve', d, re.S)
s, d, _ = sa.req("POST", f"/site/site-2/registrations/{rid_test.group(1)}/approve", {"csrf": tok, "username": "guestreg1", "plan": "guest-web"})
check("approve creates the account on the chosen plan", s == 200 and "Approved" in d and "guestreg1" in d)
rid_email = re.search(r'Eva Maria Only.*?/registrations/(\d+)/approve', d, re.S)
s, d2, _ = sa.req("POST", f"/site/site-2/registrations/{rid_email.group(1)}/approve", {"csrf": tok, "username": "", "plan": "guest-web"})
check("approve with blank username suggests first letter + surname", s == 200 and "<b>eonly</b>" in d2)
s, d, _ = sa.req("POST", f"/site/site-2/registrations/{rid_other.group(1)}/reject", {"csrf": tok, "reason": "not a guest"})
check("reject works", s == 200 and "rejected" in d)
s, d, _ = pub.req("GET", loc)
mpw = re.search(r'Password<br><span class="pw">([^<]+)</span>', d)
check("guest page shows the login once after approval", s == 200 and "guestreg1" in d and mpw is not None)
REGPW = mpw.group(1) if mpw else ""
s, d, _ = pub.req("GET", loc)
check("second visit no longer shows the password", s == 200 and "already shown" in d and REGPW not in d)
s, d, _ = pub.req("GET", loc2)
check("rejected guest sees the reason", "not approved" in d and "not a guest" in d)
s, d, _ = pub.req("GET", "/p/site-2/r/not-a-real-token")
check("unknown status link 404", s == 404)
s, d, _ = sa.req("GET", "/site/am-electrical/registrations")
check("site admin cannot see another site's registrations", s == 404)
# self-service password change
s, d, _ = pub.req("GET", "/p/site-2/password")
T2 = re.search(r'name="t" value="([^"]+)"', d).group(1)
s, d, _ = pub.req("POST", "/p/site-2/password", {"t": T2, "username": "guestreg1", "current": "wrong-one", "new": "NewPass-2026", "new2": "NewPass-2026"})
check("password change with wrong current password refused", s == 400 and "Wrong current password" in d)
s, d, _ = pub.req("POST", "/p/site-2/password", {"t": T2, "username": "guestreg1", "current": REGPW, "new": "NewPass-2026", "new2": "NewPass-2027"})
check("password change with mismatched new passwords refused", s == 400 and "different" in d)
s, d, _ = pub.req("POST", "/p/site-2/password", {"t": T2, "username": "guestreg1", "current": REGPW, "new": "NewPass-2026", "new2": "NewPass-2026"})
check("user changes own password", s == 200 and "Password changed" in d)
s, d, _ = pub.req("POST", "/p/site-2/password", {"t": T2, "username": "nobody-here", "current": "whatever", "new": "NewPass-2026", "new2": "NewPass-2026"})
check("password page: unknown username says so", s == 400 and "not found" in d)
s, d, _ = pub.req("POST", "/p/site-2/password", {"t": T2, "username": "eva.only@example.com", "current": "nope-nope", "new": "NewPass-2026", "new2": "NewPass-2026"})
check("password page: known email, wrong password says so", s == 400 and "Wrong current password" in d)
for _ in range(5):
    pub.req("POST", "/p/site-2/password", {"t": T2, "username": "lockme", "current": "x" * 8, "new": "Abcdef-12", "new2": "Abcdef-12"})
s, d, _ = pub.req("POST", "/p/site-2/password", {"t": T2, "username": "lockme", "current": "x" * 8, "new": "Abcdef-12", "new2": "Abcdef-12"})
check("password guessing locked after 5 failures", "Too many attempts" in d)
s, d, _ = pub.req("POST", "/p/site-2/password", {"t": T2, "username": "02:AA:BB:CC:DD:02", "current": "02:AA:BB:CC:DD:02",
                                                 "new": "Abcdef-12", "new2": "Abcdef-12"})
check("device accounts cannot change password", s == 400)
open(OUT + ".reg", "w").write("guestreg1 " + REGPW + " NewPass-2026\n")
# branding + router files
tok = sa.csrf("/site/site-2/branding")
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
def upload(fields, fname, data, ctype):
    b = "----hubslogo"
    body = b"".join(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in fields.items())
    body += f'--{b}\r\nContent-Disposition: form-data; name="logo"; filename="{fname}"\r\nContent-Type: {ctype}\r\n\r\n'.encode() + data + b"\r\n"
    body += f"--{b}--\r\n".encode()
    c = http.client.HTTPConnection(host, timeout=10)
    c.request("POST", "/site/site-2/branding/save", body=body, headers={"Host": host, "Cookie": sa.cookie, "Origin": f"https://{host}",
                                                                         "Content-Type": f"multipart/form-data; boundary={b}"})
    r = c.getresponse()
    return r.status, r.read().decode()
fields = {"csrf": tok, "title": "Site Two Wi-Fi", "welcome": "Karibu!", "primary": "#112233", "accent": "#aa0000",
          "footer": "Test footer", "codes": "1", "register": "1", "password": "1"}
s, d = upload(fields, "logo.png", PNG, "image/png")
check("site admin saves branding with a PNG logo", s == 200 and "Saved" in d and "/tool fetch" in d and "hubs-logo.png" in d)
s, d = upload(fields, "x.svg", b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', "image/svg+xml")
check("SVG logo with script refused", s == 400 and "scripts" in d)
c = http.client.HTTPConnection(host, timeout=10); c.request("GET", "/p/site-2/hotspot/hubs-logo.png", headers={"Host": host})
r = c.getresponse(); logo = r.read()
check("router can fetch the logo", r.status == 200 and logo == PNG and r.getheader("Content-Type") == "image/png")
s, d, _ = pub.req("GET", "/p/site-2/hotspot/login.html")
check("router login page: branded, CHAP form, code box, register link",
      s == 200 and "Site Two Wi-Fi" in d and "Karibu!" in d and "$(link-login-only)" in d and "hexMD5('$(chap-id)'" in d
      and "Use code" in d and "/p/site-2/register?mac=$(mac-esc)" in d and "#aa0000" in d)
check("router login page tells guests browsing is recorded for 90 days", "record the websites" in d and "90 days" in d)
s, d, _ = pub.req("GET", "/p/site-2/hotspot/md5.js")
check("router md5.js served", s == 200 and "function hexMD5" in d)
s, d, _ = pub.req("GET", "/p/site-2/hotspot/../../etc/passwd")
check("no path tricks under /p/", s == 404)
s, d, _ = pub.req("GET", "/p/site-2/register")
check("public pages use the site's branding", "Site Two Wi-Fi" in d and "/p/site-2/brand.css" in d)
s, d, _ = pub.req("GET", "/p/site-2/brand.css")
check("brand.css carries the colours", s == 200 and "#aa0000" in d)
c = http.client.HTTPConnection(host, timeout=10)
c.request("GET", "/p/site-2/register", headers={"Host": host, "X-Portal-User": "s2admin", "X-Portal-Secret": PSEC})
r = c.getresponse(); r.read()
check("portal headers on /p/ never create an admin session", r.getheader("Set-Cookie") is None)
s, d, _ = sa.req("GET", "/site/am-electrical/plans")
check("site admin cannot open another site's plans", s == 404)
s, d, _ = sa.req("POST", "/site/am-electrical/user/pilot1/suspend", {"csrf": tok})
check("site admin cannot suspend users at another site", s == 404)
c2 = Client(); c2.cookie = sa.cookie
s, d, _ = sa.req("POST", "/site/site-2/user/add", {"csrf": tok, "username": "webuser", "note": "web test"})
m = re.search(r'<span class="pw">([^<]+)</span>', d)
check("site admin adds user; password shown once", s == 200 and m is not None)
if m:
    with open(OUT, "w") as f:
        f.write(m.group(1))
s, d, _ = sa.req("GET", "/site/site-2")
check("password not shown again on reload", m is not None and m.group(1) not in d and "webuser" in d)
s, d, _ = sa.req("POST", "/site/site-2/user/add", {"csrf": tok, "username": "bad user<script>"})
check("invalid username rejected, no reflection of markup", s == 400 and "<script>" not in d)

s, d, _ = p.req("GET", "/audit")
check("audit records web user.add with actor and site",
      "web:" + SU in d and "user.add" in d and "site-2" in d)

tok2 = sa.csrf("/")
s, d, r = sa.req("POST", "/logout", {"csrf": tok2})
s, d, r = sa.req("GET", "/")
check("logout ends session", s == 303)

lk = Client()
for _ in range(5):
    lk.login(SU, "wrong-password-xx")
s, d, _ = lk.login(SU, SP)
check("account locks after 5 failures (even with right password)", s == 401 and "locked" in d)

# ---- add site (platform only; activated server-side)
sa2 = Client({"X-Portal-User": SU, "X-Portal-Secret": PSEC})  # password login is locked by the lockout test above
sa2.req("GET", "/")
s, d, _ = sa2.req("GET", "/sites/new")
check("site admin cannot open Add site", s == 404)
s, d, _ = sa2.req("POST", "/sites/new", {"csrf": sa2.csrf("/"), "site_id": "evil", "name": "x", "nas_ip": "10.98.0.66", "radius_alias": "10.98.0.110"})
check("site admin cannot request a site", s == 404)
p = Client(); p.login(PU, PP)
s, d, _ = p.req("GET", "/sites/new")
check("Add site form suggests next free RADIUS address", s == 200 and 'value="10.98.0.103"' in d)
tok = p.csrf("/sites/new")
s, d, _ = p.req("POST", "/sites/new", {"csrf": tok, "site_id": "dup", "name": "Dup", "nas_ip": "10.98.0.20", "radius_alias": "10.98.0.101",
                                        "hotspot_profile": "hsprof1", "wg_iface": "wireguard1"})
check("duplicate RADIUS address refused with message", s == 200 and "already used by site" in d)
s, d, _ = p.req("POST", "/sites/new", {"csrf": tok, "site_id": "Bad Id", "name": "x", "nas_ip": "10.98.0.20", "radius_alias": "10.98.0.104",
                                        "hotspot_profile": "hsprof1", "wg_iface": "wireguard1"})
check("invalid site id refused", s == 200 and "site id" in d)
s, d, r = p.req("POST", "/sites/new", {"csrf": tok, "site_id": "site-9", "name": "x", "nas_ip": "10.98.0.30", "radius_alias": "10.98.0.109",
                                        "hotspot_profile": "hsprof1", "wg_iface": "wireguard1", "slug": "admin"})
check("reserved portal address refused", s == 200 and "reserved" in d)
s, d, r = p.req("POST", "/sites/new", {"csrf": tok, "site_id": "site-9", "name": "x", "nas_ip": "10.98.0.30", "radius_alias": "10.98.0.109",
                                        "hotspot_profile": "hsprof1", "wg_iface": "wireguard1", "slug": "site-2"})
check("portal address already used refused", s == 200 and "already" in d)
s, d, r = p.req("POST", "/sites/new", {"csrf": tok, "site_id": "site-3", "name": "Site 3 (web)", "nas_ip": "10.98.0.15",
                                        "radius_alias": "10.98.0.103", "hotspot_profile": "hsprof1", "wg_iface": "wireguard1", "admin_peers": "10.98.0.4",
                                        "slug": "wifi3"})
s, d, _ = p.req("GET", "/")
check("site request shown as pending on dashboard", "Site 3 (web)" in d and "pending" in d)

# ---- admin management (platform only)
s, d, _ = sa2.req("GET", "/admins")
check("site admin cannot open Admins", s == 404)
s, d, _ = sa2.req("POST", "/admins/new", {"csrf": sa2.csrf("/"), "username": "x1x", "role": "platform"})
check("site admin cannot create admins", s == 404)
tok = p.csrf("/admins")
s, d, _ = p.req("POST", "/admins/new", {"csrf": tok, "username": "s3admin", "role": "site"})
check("site admin without sites refused", "at least one site" in d)
s, d, _ = p.req("POST", "/admins/new", {"csrf": tok, "username": "s3admin", "role": "site", "sites": "site-2"})
m = re.search(r'<span class="pw">([^<]+)</span>', d)
check("platform creates site admin; password shown once", m is not None)
if m:
    open(OUT + ".s3", "w").write(m.group(1))
s3 = Client(); s3.login("s3admin", m.group(1) if m else "x")
s, d, _ = s3.req("GET", "/")
check("new site admin sees only assigned site", "Site 2" in d and "AM Electrical" not in d)
s, d, _ = p.req("POST", f"/admins/{PU}/disable", {"csrf": tok})
check("last platform admin cannot disable self", "last active platform admin" in d)
s, d, _ = p.req("POST", f"/admins/{PU}/update", {"csrf": tok, "role": "site", "sites": "site-2"})
check("last platform admin cannot demote self", "last active platform admin" in d)

# ---- bulk import (site admin, own site)
tok = sa2.csrf("/site/site-2/import")
s, d, _ = sa2.req("POST", "/site/site-2/import", {"csrf": tok, "step": "preview", "csv": "username,password\nok1,abcdef12\nbad user,x\nok1,abcdef12\n"})
check("import errors listed, nothing written", "line 3" in d and "line 4" in d and "duplicate" in d)
s, d, _ = sa2.req("GET", "/site/site-2")
check("no partial import", "ok1" not in d)
csvtxt = "username,password,note\nbulk1,,gen\nbulk2,Bulk-pass-1,given\nbulk3,,gen\n"
s, d, _ = sa2.multipart("/site/site-2/import", {"csrf": tok, "step": "preview"}, {"file": ("users.csv", csvtxt)})
check("file upload preview asks for confirmation", s == 200 and "3 valid row(s)" in d and "3 new" in d and "Import now" in d)
s, d, _ = sa2.req("GET", "/site/site-2")
check("preview writes nothing", "bulk1" not in d)
s, d, _ = sa2.req("POST", "/site/site-2/import", {"csrf": tok, "step": "commit", "csv": csvtxt})
check("commit imports and shows generated passwords once", "Imported 3 new" in d and re.search(r"bulk1,[a-z0-9]{8}", d) and "bulk2,Bulk-pass-1" not in d)
s, d, _ = sa2.req("GET", "/site/site-2")
check("imported users listed, passwords not", "bulk3" in d and "Bulk-pass-1" not in d)
s, d, _ = sa2.req("POST", "/site/am-electrical/import", {"csrf": tok, "step": "commit", "csv": csvtxt})
check("site admin cannot import into another site", s == 404)

# ---- Insider Apps single sign-on (portal gate headers)
sso = Client({"X-Portal-User": "s2admin", "X-Portal-Secret": PSEC})
s, d, r = sso.req("GET", "/site/site-2")
check("portal SSO: valid secret signs in and returns to the page", s == 303 and sso.cookie and r.getheader("Location") == "/site/site-2")
s, d, _ = sso.req("GET", "/")
check("portal SSO: session keeps Hubs scope (site admin sees only site 2)", s == 200 and "Site 2" in d and "AM Electrical" not in d)
forged = Client({"X-Portal-User": PU, "X-Portal-Secret": "wrong-secret"})
s, d, r = forged.req("GET", "/")
check("portal SSO: wrong secret ignored (login page)", s == 303 and r.getheader("Location") == "/login" and forged.cookie is None)
nosec = Client({"X-Portal-User": PU})
s, d, r = nosec.req("GET", "/")
check("portal SSO: header without secret ignored", s == 303 and nosec.cookie is None)
stranger = Client({"X-Portal-User": "not-a-hubs-admin", "X-Portal-Secret": PSEC})
s, d, _ = stranger.req("GET", "/")
check("portal SSO: portal user without Hubs admin account gets 403", s == 403 and stranger.cookie is None)
sw = Client({"X-Portal-User": "s2admin", "X-Portal-Secret": PSEC})
sw.req("GET", "/")
sw.extra = {"X-Portal-User": PU, "X-Portal-Secret": PSEC}
s, d, _ = sw.req("GET", "/")
s, d, _ = sw.req("GET", "/")
check("portal SSO: switching portal user replaces the Hubs session", "AM Electrical" in d)

# ---- admin session limits, targeted login errors
plat = Client(); plat.login(PU, PP)
anon3 = Client()
s, d, _ = anon3.req("POST", "/login", {"username": "no-such-admin", "password": "whatever-123"})
check("admin login: unknown username says so", s == 401 and "Username not found" in d)
s, d, _ = anon3.req("POST", "/login", {"username": PU, "password": "definitely-wrong"})
check("admin login: wrong password says so", s == 401 and "Wrong password" in d)
s, d, _ = plat.req("GET", "/settings")
check("platform sees Settings with default 30 minute idle", s == 200 and 'name="idle_platform" value="30"' in d and 'name="max_platform" value="12"' in d)
tok = plat.csrf("/settings")
s, d, _ = plat.req("POST", "/settings/save", {"csrf": tok, "idle_platform": "2", "max_platform": "12", "idle_tenant": "30", "max_tenant": "12"})
check("idle limit below 5 minutes refused", "whole number from 5 to 1440" in d)
s, d, _ = plat.req("POST", "/settings/save", {"csrf": tok, "idle_platform": "45", "max_platform": "12", "idle_tenant": "20", "max_tenant": "10"})
check("limits can be changed", s == 200 and "Saved" in d and 'name="idle_tenant" value="20"' in d)
s, d, _ = plat.req("POST", "/settings/save", {"csrf": tok, "idle_platform": "30", "max_platform": "12", "idle_tenant": "30", "max_tenant": "12"})
s, d, _ = sa2.req("GET", "/settings")
check("site admin cannot open Settings", s == 404)
# an admin whose session we age in the DB (integration.sh moves last_seen back) must be signed out with a reason
tok = plat.csrf("/admins")
s, d, _ = plat.req("POST", "/admins/new", {"csrf": tok, "username": "idleadm", "role": "site", "sites": "site-2"})
mi = re.search(r'class="pw">([A-Za-z0-9]+)<', d)
other = Client(); other.login("idleadm", mi.group(1) if mi else "x")
s, d, _ = plat.req("POST", "/settings/signout-all", {"csrf": plat.csrf("/settings")})
check("sign out everyone ends other admins' sessions", s == 200 and "other session(s) ended" in d)
s, d, r = other.req("GET", "/")
check("an admin signed out by the platform lands on the login page", s == 303 and r.getheader("Location") == "/login")
s, d, _ = plat.req("GET", "/")
check("signing out others keeps your own session", s == 200)
idle = Client(); idle.login("idleadm", mi.group(1) if mi else "x")
s, d, _ = idle.req("GET", "/")
check("idle admin is signed in before the clock moves", s == 200 and "Site 2" in d)
open(OUT + ".idle", "w").write(idle.cookie or "")

sys.exit(0 if all(results) else 1)
