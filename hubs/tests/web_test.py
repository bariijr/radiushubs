"""Admin UI checks. Runs inside a container on the admin network.
argv: base_url platform_user platform_pw site_user site_pw out_pw_file"""
import http.client
import re
import sys
import urllib.parse

BASE, PU, PP, SU, SP, OUT, PSEC = sys.argv[1:8]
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
                h["Origin"] = f"https://{host}"
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read().decode()
        sc = r.getheader("Set-Cookie")
        if sc and sc.split("=", 1)[1].split(";")[0]:
            self.cookie = sc.split(";")[0]
        return r.status, data, r

    def login(self, u, p):
        return self.req("POST", "/login", {"username": u, "password": p})

    def csrf(self, page="/"):
        _, d, _ = self.req("GET", page)
        m = re.search(r'name="csrf" value="([^"]+)"', d)
        return m.group(1) if m else ""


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

sys.exit(0 if all(results) else 1)
