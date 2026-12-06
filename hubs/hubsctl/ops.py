"""Plans, vouchers, monitoring and reports for one site (stdlib only).

Shared by the CLI and the admin website. All writes go to the site's own SQLite DB;
FreeRADIUS reads plans live (no restart), except that the daily/expiry counters need the
sqlcounter modules shipped in the RADIUS templates.
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import re
import secrets
import time

from . import core, identity
from .core import (MAC_RE, HubsError, PLAN_RE, RATE_RE, STANDARD_PLAN, _insert_user, _set_password, canonical_username,
                   now, refresh_site_policy, site_db, tx, user_add, validate_user_password)

# --------------------------------------------------------------------------- plans


def plan_list(site_id: str) -> list[dict]:
    con = site_db(site_id)
    rows = con.execute("""SELECT p.*, (SELECT COUNT(*) FROM hubs_users u WHERE u.plan=p.name) AS users
                          FROM hubs_plans p ORDER BY p.name='standard' DESC, p.name""").fetchall()
    con.close()
    return [dict(r) for r in rows]


def plan_describe(p: dict) -> str:
    parts = [f"speed {p['rate']}" if p["rate"] else "full speed"]
    if p.get("burst") and p["rate"]:
        parts[0] += f" (burst {p['burst']})"
    parts.append(f"{p['daily_minutes']} min/day" if p["daily_minutes"] else "no daily limit")
    if p.get("data_mb"):
        per = p.get("data_period") or "total"
        parts.append(f"{human_mb(p['data_mb'])} data " + ("in total" if per == "total" else f"per {({'daily': 'day', 'weekly': 'week', 'monthly': 'month'})[per]}"))
    if p["validity_hours"]:
        parts.append(f"valid {p['validity_hours']} h from first login")
    if p.get("devices", 1) > 1:
        parts.append(f"{p['devices']} devices at once")
    if p.get("window_from") and p.get("window_to"):
        days = {"Al": "every day", "Wk": "Mon-Fri", "Wd": "weekends"}.get(p.get("window_days") or "Al", "")
        parts.append(f"only {p['window_from'][:2]}:{p['window_from'][2:]}-{p['window_to'][:2]}:{p['window_to'][2:]} {days}")
    if p.get("price"):
        parts.append(f"price {p['price']:,}")
    return ", ".join(parts)


def human_mb(mb: int) -> str:
    return f"{mb / 1024:g} GB" if mb >= 1024 and mb % 1024 == 0 else f"{mb} MB"


WINDOW_DAYS = ("", "Al", "Wk", "Wd")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):?([0-5]\d)$")


def plan_save(site_id: str, name: str, label: str, rate: str = "", daily_minutes: int = 0,
              validity_hours: int = 0, data_mb: int = 0, price: int = 0, devices: int = 1, window_days: str = "",
              window_from: str = "", window_to: str = "", burst: str = "", data_period: str = "total") -> str:
    name = (name or "").strip().lower()
    label = (label or "").strip()[:60] or name
    rate = (rate or "").strip().replace(" ", "")
    burst = (burst or "").strip().replace(" ", "")
    if not PLAN_RE.match(name):
        raise HubsError("plan id: 2-24 of a-z 0-9 - (e.g. guest-30m)")
    if rate and not RATE_RE.match(rate):
        raise HubsError("speed: upload/download like 512k/512k or 2M/4M; empty = no limit")
    if burst and (not rate or not RATE_RE.match(burst)):
        raise HubsError("burst speed needs a normal speed and looks like 2M/2M")
    try:
        daily_minutes, validity_hours = int(daily_minutes or 0), int(validity_hours or 0)
        data_mb, price, devices = int(data_mb or 0), int(price or 0), int(devices or 1)
    except ValueError:
        raise HubsError("minutes, hours, data, price and devices must be whole numbers") from None
    if not 0 <= daily_minutes <= 1440:
        raise HubsError("daily minutes: 0 (no limit) to 1440")
    if not 0 <= validity_hours <= 8760:
        raise HubsError("validity hours: 0 (no expiry) to 8760")
    if not 0 <= data_mb <= 10_000_000:
        raise HubsError("data cap in MB: 0 (no cap) to 10,000,000")
    if not 0 <= price <= 100_000_000:
        raise HubsError("price: 0 to 100,000,000")
    data_period = (data_period or "total").strip()
    if data_period not in core.DATA_PERIODS:
        raise HubsError("data cap period: total, daily, weekly or monthly")
    if not 1 <= devices <= 10:
        raise HubsError("devices at once: 1 to 10")
    window_days = (window_days or "").strip()
    wf = wt = ""
    if (window_from or window_to):
        m1, m2 = TIME_RE.match((window_from or "").strip()), TIME_RE.match((window_to or "").strip())
        if not (m1 and m2):
            raise HubsError("allowed hours: give both times as HH:MM, for example 06:00 and 22:00")
        wf, wt = m1.group(1) + m1.group(2), m2.group(1) + m2.group(2)
        if wt <= wf:
            raise HubsError("allowed hours must end after they start (windows past midnight are not supported)")
        window_days = window_days or "Al"
    if window_days not in WINDOW_DAYS:
        raise HubsError("allowed days: every day, Mon-Fri or weekends")
    con = site_db(site_id)
    with tx(con):
        t = now()
        con.execute("""INSERT INTO hubs_plans(name,label,rate,daily_minutes,validity_hours,created_at,updated_at,data_mb,price,devices,
                         window_days,window_from,window_to,burst,data_period)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET label=excluded.label, rate=excluded.rate,
                       daily_minutes=excluded.daily_minutes, validity_hours=excluded.validity_hours, data_mb=excluded.data_mb,
                       price=excluded.price, devices=excluded.devices, window_days=excluded.window_days,
                       window_from=excluded.window_from, window_to=excluded.window_to, burst=excluded.burst, data_period=excluded.data_period,
                       updated_at=excluded.updated_at""", (name, label, rate, daily_minutes, validity_hours, t, t, data_mb, price,
                                                           devices, window_days if wf else "", wf, wt, burst, data_period))
    con.close()
    refresh_site_policy(site_id)
    return name


def plan_delete(site_id: str, name: str) -> None:
    if name == STANDARD_PLAN:
        raise HubsError("the standard plan cannot be deleted")
    con = site_db(site_id)
    with tx(con):
        n = con.execute("SELECT COUNT(*) FROM hubs_users WHERE plan=?", (name,)).fetchone()[0]
        if n:
            raise HubsError(f"plan '{name}' still has {n} user(s)/voucher(s); move or delete them first")
        con.execute("DELETE FROM hubs_plans WHERE name=?", (name,))
        g = f"plan-{name}"
        con.execute("DELETE FROM radgroupcheck WHERE groupname=?", (g,))
        con.execute("DELETE FROM radgroupreply WHERE groupname=?", (g,))
    con.close()


# --------------------------------------------------------------------------- vouchers

VOUCHER_DIGITS = 10   # digits only: easy to type on a phone, ~10^10 space


def voucher_batch(site_id: str, plan: str, count: int, note: str = "") -> tuple[str, list[str]]:
    """Create `count` single-device codes on `plan`. Username = password = code."""
    try:
        count = int(count)
    except ValueError:
        raise HubsError("count must be a number") from None
    if not 1 <= count <= 500:
        raise HubsError("make 1-500 codes per batch")
    batch = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
    con = site_db(site_id)
    codes: list[str] = []
    with tx(con):
        if not con.execute("SELECT 1 FROM hubs_plans WHERE name=?", (plan,)).fetchone():
            raise HubsError(f"no plan '{plan}' at this site")
        taken = {r[0] for r in con.execute("SELECT username FROM hubs_users")}
        while len(codes) < count:
            c = "".join(secrets.choice("0123456789") for _ in range(VOUCHER_DIGITS))
            if c[0] != "0" and c not in taken:
                taken.add(c)
                codes.append(c)
        for c in codes:
            _insert_user(con, c, c, note, plan, "voucher", batch)
    con.close()
    return batch, codes


def voucher_batches(site_id: str) -> list[dict]:
    con = site_db(site_id)
    rows = con.execute("""
      SELECT u.batch, u.plan, MIN(u.note) AS note, MIN(u.created_at) AS created_at, COUNT(*) AS total,
        SUM(EXISTS(SELECT 1 FROM radacct a WHERE a.username=u.username)) AS used,
        SUM(u.status='disabled') AS disabled, MAX(IFNULL((SELECT price FROM hubs_plans p WHERE p.name=u.plan),0)) AS price
      FROM hubs_users u WHERE u.kind='voucher' GROUP BY u.batch ORDER BY created_at DESC""").fetchall()
    con.close()
    return [dict(r) for r in rows]


def voucher_codes(site_id: str, batch: str) -> list[dict]:
    con = site_db(site_id)
    rows = con.execute("""
      SELECT u.username AS code, u.plan, u.status, u.note,
        (SELECT MIN(acctstarttime) FROM radacct a WHERE a.username=u.username) AS first_use
      FROM hubs_users u WHERE u.kind='voucher' AND u.batch=? ORDER BY u.username""", (batch,)).fetchall()
    con.close()
    return [dict(r) for r in rows]


def voucher_batch_disable(site_id: str, batch: str) -> int:
    """Disable every unused code in a batch (lost/stolen printouts)."""
    con = site_db(site_id)
    with tx(con):
        rows = [r[0] for r in con.execute(
            "SELECT username FROM hubs_users u WHERE kind='voucher' AND batch=? AND status='active' "
            "AND NOT EXISTS(SELECT 1 FROM radacct a WHERE a.username=u.username)", (batch,))]
        for u in rows:
            con.execute("UPDATE hubs_users SET status='disabled', updated_at=? WHERE username=?", (now(), u))
            con.execute("DELETE FROM radcheck WHERE username=? AND attribute='Auth-Type'", (u,))
            con.execute("INSERT INTO radcheck(username,attribute,op,value) VALUES(?,?,?,?)", (u, "Auth-Type", ":=", "Reject"))
    con.close()
    return len(rows)


# --------------------------------------------------------------------------- monitoring


def online(site_id: str) -> list[dict]:
    """Open sessions with device details (MAC, IP), plan and usage so far."""
    con = site_db(site_id)
    rows = con.execute("""
      SELECT a.username, a.callingstationid AS mac, a.framedipaddress AS ip, a.acctsessionid,
        a.acctstarttime AS started, a.acctupdatetime AS updated, IFNULL(a.acctsessiontime,0) AS seconds,
        IFNULL(a.acctinputoctets,0) AS up_bytes, IFNULL(a.acctoutputoctets,0) AS down_bytes,
        IFNULL(u.kind,'') AS kind, IFNULL(u.plan,'') AS plan, IFNULL(u.note,'') AS note, IFNULL(u.status,'') AS status
      FROM radacct a LEFT JOIN hubs_users u ON u.username=a.username
      WHERE a.acctstoptime IS NULL ORDER BY a.acctstarttime DESC""").fetchall()
    con.close()
    return [dict(r) for r in rows]


def request_kick(site_id: str, username: str, actor: str) -> int:
    """Queue a RADIUS Disconnect for every open session of `username` (sent by `./hubs reconcile`)."""
    username = canonical_username(username)
    con = site_db(site_id)
    with tx(con):
        sess = con.execute("""SELECT acctsessionid, framedipaddress, IFNULL(connectinfo_start,'') FROM radacct
                              WHERE username=? AND acctstoptime IS NULL""", (username,)).fetchall()
        for s in sess:
            # the router knows the session by what the person typed (username, phone or email)
            con.execute("INSERT INTO hubs_kicks(username,acctsessionid,framedip,requested_by,created_at,typed) VALUES(?,?,?,?,?,?)",
                        (username, s[0], s[1], actor, now(), s[2] if s[2] != username and core.USERNAME_RE.match(s[2]) else ""))
    con.close()
    return len(sess)


def enforce_data_caps(site_id: str) -> int:
    """Disconnect online accounts whose plan data cap (for the current day/week/month, or in total) is used up.
    RADIUS refuses their next login; this ends the session they are in. Run by `./hubs reconcile`."""
    con = site_db(site_id)
    rows = con.execute("""SELECT DISTINCT a.username, p.data_mb, p.data_period FROM radacct a
        JOIN hubs_users u ON u.username=a.username JOIN hubs_plans p ON p.name=u.plan
        WHERE a.acctstoptime IS NULL AND p.data_mb > 0
          AND NOT EXISTS (SELECT 1 FROM hubs_kicks k WHERE k.username=a.username AND k.done_at IS NULL)""").fetchall()
    over = []
    for user, mb, per in rows:
        used = con.execute("""SELECT IFNULL(SUM(IFNULL(acctinputoctets,0)+IFNULL(acctoutputoctets,0)),0) FROM radacct
                              WHERE username=? AND CAST(acctstarttime AS INTEGER) >= ?""", (user, core.period_start(per or "total"))).fetchone()[0]
        if used >= mb * 1048576:
            over.append(user)
    con.close()
    return sum(request_kick(site_id, u, "data-cap") for u in over)


def pending_kicks(site_id: str) -> list[dict]:
    con = site_db(site_id)
    rows = con.execute("SELECT * FROM hubs_kicks WHERE done_at IS NULL ORDER BY id").fetchall()
    con.close()
    return [dict(r) for r in rows]


def finish_kick(site_id: str, kick_id: int, result: str) -> None:
    con = site_db(site_id)
    with tx(con):
        con.execute("UPDATE hubs_kicks SET done_at=?, result=? WHERE id=?", (now(), result[:120], kick_id))
    con.close()


# --------------------------------------------------------------------------- reports

DAY = 86400


def _range(days: int | None = None, start: str = "", end: str = "") -> tuple[int, int]:
    """[from, to) as epoch seconds. Dates are YYYY-MM-DD in local time (Africa/Dar_es_Salaam on the server)."""
    if start or end:
        try:
            f = int(time.mktime(time.strptime(start, "%Y-%m-%d"))) if start else 0
            t = int(time.mktime(time.strptime(end, "%Y-%m-%d"))) + DAY if end else now() + 1
        except ValueError:
            raise HubsError("dates must be YYYY-MM-DD") from None
        if t <= f:
            raise HubsError("end date must be on or after start date")
        return f, t
    days = days or 7
    lt = time.localtime()
    midnight = int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))
    return midnight - (days - 1) * DAY, now() + 1


def usage_summary(site_id: str, days: int | None = 7, start: str = "", end: str = "") -> dict:
    f, t = _range(days, start, end)
    con = site_db(site_id)
    q = "FROM radacct WHERE acctstarttime >= ? AND acctstarttime < ?"
    tot = dict(con.execute(f"""SELECT COUNT(*) AS sessions, COUNT(DISTINCT username) AS users,
        IFNULL(SUM(acctsessiontime),0) AS seconds, IFNULL(SUM(acctinputoctets),0) AS up_bytes,
        IFNULL(SUM(acctoutputoctets),0) AS down_bytes {q}""", (f, t)).fetchone())
    top = [dict(r) for r in con.execute(f"""SELECT username, COUNT(*) AS sessions, IFNULL(SUM(acctsessiontime),0) AS seconds,
        IFNULL(SUM(acctinputoctets),0)+IFNULL(SUM(acctoutputoctets),0) AS bytes {q}
        GROUP BY username ORDER BY bytes DESC LIMIT 10""", (f, t))]
    daily = [dict(r) for r in con.execute(f"""SELECT date(acctstarttime,'unixepoch','localtime') AS day, COUNT(*) AS sessions,
        COUNT(DISTINCT username) AS users, IFNULL(SUM(acctsessiontime),0) AS seconds,
        IFNULL(SUM(acctinputoctets),0)+IFNULL(SUM(acctoutputoctets),0) AS bytes {q}
        GROUP BY day ORDER BY day""", (f, t))]
    logins = dict(con.execute("""SELECT SUM(reply='Access-Accept') AS accepted, SUM(reply='Access-Reject') AS rejected
        FROM radpostauth WHERE authdate >= datetime(?, 'unixepoch') AND authdate < datetime(?, 'unixepoch')""",
                              (f, t)).fetchone())
    counts = dict(con.execute("""SELECT COUNT(*) AS accounts, SUM(kind='user') AS users, SUM(kind='device') AS devices,
        SUM(kind='voucher') AS vouchers, SUM(status='disabled') AS disabled FROM hubs_users""").fetchone())
    online_now = con.execute("SELECT COUNT(*) FROM radacct WHERE acctstoptime IS NULL").fetchone()[0]
    con.close()
    return {"from": f, "to": t, "totals": tot, "top": top, "daily": daily, "logins": logins,
            "accounts": counts, "online": online_now}


def sessions_csv(site_id: str, days: int | None = 7, start: str = "", end: str = "") -> str:
    f, t = _range(days, start, end)
    con = site_db(site_id)
    rows = con.execute("""
      SELECT a.username, IFNULL(u.kind,'') kind, IFNULL(u.plan,'') plan, a.callingstationid, a.framedipaddress,
        datetime(a.acctstarttime,'unixepoch','localtime'),
        CASE WHEN a.acctstoptime IS NULL THEN '' ELSE datetime(a.acctstoptime,'unixepoch','localtime') END,
        IFNULL(a.acctsessiontime,0), IFNULL(a.acctinputoctets,0), IFNULL(a.acctoutputoctets,0), a.acctterminatecause
      FROM radacct a LEFT JOIN hubs_users u ON u.username=a.username
      WHERE a.acctstarttime >= ? AND a.acctstarttime < ? ORDER BY a.acctstarttime""", (f, t)).fetchall()
    con.close()
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["username", "kind", "plan", "mac", "ip", "start", "stop", "seconds", "upload_bytes", "download_bytes",
                "end_reason"])
    for r in rows:
        w.writerow([_csv_safe(v) for v in r])
    return out.getvalue()


def _csv_safe(v):
    """Stop spreadsheet formula injection from user-controlled text (usernames, notes)."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def human_bytes(n: int) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def human_secs(s: int) -> str:
    s = int(s or 0)
    h, m = divmod(s // 60, 60)
    return f"{h}h {m:02d}m" if h else f"{m}m"




# --------------------------------------------------------------------------- self-registration

MAX_PENDING = 50


def register(site_id: str, first: str, middle: str, last: str, phone: str = "", email: str = "",
             note: str = "", mac: str = "") -> str:
    """Store a pending request. Needs first + last name and a phone and/or an email.
    Returns the secret status token (only its hash is stored)."""
    first, middle, last = (identity.clean_name(first, "First name", True), identity.clean_name(middle, "Middle name"),
                           identity.clean_name(last, "Last name", True))
    phone = identity.normalize_phone(phone) if (phone or "").strip() else ""
    email = identity.normalize_email(email) if (email or "").strip() else ""
    if not phone and not email:
        raise HubsError("enter a phone number or an email (or both)")
    note = re.sub(r"[\x00-\x1f<>]", "", note or "").strip()[:100]
    mac = canonical_username(mac) if mac else ""
    if mac and not MAC_RE.match(mac):
        mac = ""
    token = secrets.token_urlsafe(24)
    con = site_db(site_id)
    try:
        with tx(con):
            if con.execute("SELECT COUNT(*) FROM hubs_registrations WHERE status='pending'").fetchone()[0] >= MAX_PENDING:
                raise HubsError("registration is busy right now; please ask the reception")
            for col, val in (("phone", phone), ("email", email)):
                if val and con.execute(f"SELECT 1 FROM hubs_registrations WHERE {col}=? AND status='pending'", (val,)).fetchone():
                    raise HubsError(f"this {col} already has a request waiting for approval")
            for ident in ([phone] if phone else []) + ([email] if email else []):
                if con.execute("SELECT 1 FROM hubs_aliases WHERE identifier=?", (ident,)).fetchone():
                    raise HubsError("you already have an account: sign in, or ask the reception to reset your password")
            con.execute("""INSERT INTO hubs_registrations(token_hash,name,first_name,middle_name,last_name,phone,email,note,mac,created_at)
                           VALUES(?,?,?,?,?,?,?,?,?,?)""",
                        (_th(token), identity.display_name(first, middle, last), first, middle, last, phone, email, note, mac, now()))
    finally:
        con.close()
    return token


def _th(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def registration_status(site_id: str, token: str) -> dict | None:
    """For the guest's waiting page. Returns credentials exactly once after approval."""
    con = site_db(site_id)
    try:
        with tx(con):
            r = con.execute("SELECT * FROM hubs_registrations WHERE token_hash=?", (_th(token or ""),)).fetchone()
            if r and r["status"] == "approved" and r["pw_once"]:
                con.execute("UPDATE hubs_registrations SET status='collected', pw_once='' WHERE id=?", (r["id"],))
    finally:
        con.close()
    return dict(r) if r else None


def registrations(site_id: str, status: str | None = "pending", limit: int = 200) -> list[dict]:
    con = site_db(site_id)
    if status:
        rows = con.execute("SELECT * FROM hubs_registrations WHERE status=? ORDER BY id DESC LIMIT ?", (status, limit))
    else:
        rows = con.execute("SELECT * FROM hubs_registrations WHERE status!='pending' ORDER BY id DESC LIMIT ?", (limit,))
    out = [dict(r) for r in rows]
    con.close()
    return out


def pending_count(site_id: str) -> int:
    try:
        con = site_db(site_id)
    except HubsError:
        return 0
    n = con.execute("SELECT COUNT(*) FROM hubs_registrations WHERE status='pending'").fetchone()[0]
    con.close()
    return n


def approve(site_id: str, reg_id: int, username: str, plan: str, actor: str) -> tuple[str, str]:
    """Create the Wi-Fi account. The password is kept until the guest's page shows it once."""
    con = site_db(site_id)
    r = con.execute("SELECT * FROM hubs_registrations WHERE id=?", (reg_id,)).fetchone()
    con.close()
    if not r or r["status"] != "pending":
        raise HubsError("this request is no longer pending")
    username, pw = person_add(site_id, first=r["first_name"], middle=r["middle_name"], last=r["last_name"],
                              phone=r["phone"], email=r["email"], username=username, plan=plan,
                              note=f"self-registered{' · ' + r['note'] if r['note'] else ''}")
    con = site_db(site_id)
    with tx(con):
        con.execute("""UPDATE hubs_registrations SET status='approved', username=?, pw_once=?, decided_at=?, decided_by=?
                       WHERE id=?""", (username, pw, now(), actor, reg_id))
    con.close()
    return username, pw


def person_add(site_id: str, first: str, last: str, middle: str = "", phone: str = "", email: str = "",
               username: str = "", password: str | None = None, plan: str = STANDARD_PLAN, note: str = "") -> tuple[str, str]:
    """A named person's account. Username defaults to first letter + surname. Returns (username, password)."""
    first, last = identity.clean_name(first, "First name", True), identity.clean_name(last, "Last name", True)
    phone, email = (phone or "").strip(), (email or "").strip()
    if not phone and not email:
        raise HubsError("enter a phone number or an email (or both)")
    pw = core.validate_user_password(password) if password else core.gen_password()
    con = site_db(site_id)
    try:
        with tx(con):
            taken = lambda u: bool(con.execute("SELECT 1 FROM hubs_users WHERE username=?", (u,)).fetchone()
                                   or con.execute("SELECT 1 FROM hubs_aliases WHERE identifier=?", (u,)).fetchone())
            username = (username or "").strip()
            if username:
                username = identity.username_ok_for_people(username)
                if taken(username):
                    raise HubsError(f"username '{username}' is already taken at this site")
            else:
                username = identity.suggest_username(first, last, taken)
            plan = core._require_plan(con, plan)
            _insert_user(con, username, pw, note, plan, "user")
            identity.set_identity(con, username, first, middle, last, phone, email)
    finally:
        con.close()
    return username, pw


def person_update(site_id: str, username: str, first: str, middle: str, last: str, phone: str, email: str) -> None:
    con = site_db(site_id)
    try:
        with tx(con):
            u = con.execute("SELECT kind FROM hubs_users WHERE username=?", (username,)).fetchone()
            if not u:
                raise HubsError(f"no user '{username}'")
            if u["kind"] != "user":
                raise HubsError("devices and codes have no personal details")
            identity.set_identity(con, username, first, middle, last, phone, email)
    finally:
        con.close()


def reject(site_id: str, reg_id: int, reason: str, actor: str) -> None:
    con = site_db(site_id)
    with tx(con):
        n = con.execute("""UPDATE hubs_registrations SET status='rejected', reason=?, decided_at=?, decided_by=?
                           WHERE id=? AND status='pending'""", ((reason or "").strip()[:120], now(), actor, reg_id)).rowcount
    con.close()
    if not n:
        raise HubsError("this request is no longer pending")


def prune_registrations(site_id: str, days: int = 90) -> int:
    """Personal data retention: drop decided requests older than `days`; clear uncollected passwords after 7 days."""
    con = site_db(site_id)
    with tx(con):
        n = con.execute("DELETE FROM hubs_registrations WHERE status!='pending' AND decided_at < ?", (now() - days * DAY,)).rowcount
        con.execute("UPDATE hubs_registrations SET pw_once='' WHERE pw_once!='' AND decided_at < ?", (now() - 7 * DAY,))
    con.close()
    return n


# --------------------------------------------------------------------------- self-service password change


def change_password(site_id: str, username: str, current: str, new: str) -> None:
    """Wi-Fi user changes their own password. Only normal user accounts (not devices or codes)."""
    typed = (username or "").strip()
    validate_user_password(new or "")
    if new == current:
        raise HubsError("the new password must be different")
    con = site_db(site_id)
    with tx(con):
        username = identity.resolve_login(con, typed) or typed
        u = con.execute("SELECT kind, status FROM hubs_users WHERE username=?", (username,)).fetchone()
        pw = con.execute("SELECT value FROM radcheck WHERE username=? AND attribute='Cleartext-Password'", (username,)).fetchone()
        if not u or u["kind"] != "user":
            raise HubsError("Username, phone or email not found. Check it and your current password.")
        if u["status"] != "active":
            raise HubsError("This account is disabled. Please contact the reception.")
        if not (pw and hmac.compare_digest((pw[0] or "").encode(), (current or "").encode())):
            raise HubsError("Wrong current password.")
        _set_password(con, username, new)
        con.execute("UPDATE hubs_users SET updated_at=? WHERE username=?", (now(), username))
    con.close()
