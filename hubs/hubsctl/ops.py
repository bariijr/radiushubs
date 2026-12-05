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
    parts.append(f"{p['daily_minutes']} min/day" if p["daily_minutes"] else "no daily limit")
    if p["validity_hours"]:
        parts.append(f"valid {p['validity_hours']} h from first login")
    return ", ".join(parts)


def plan_save(site_id: str, name: str, label: str, rate: str = "", daily_minutes: int = 0,
              validity_hours: int = 0) -> str:
    name = (name or "").strip().lower()
    label = (label or "").strip()[:60] or name
    rate = (rate or "").strip().replace(" ", "")
    if not PLAN_RE.match(name):
        raise HubsError("plan id: 2-24 of a-z 0-9 - (e.g. guest-30m)")
    if rate and not RATE_RE.match(rate):
        raise HubsError("speed: upload/download like 512k/512k or 2M/4M; empty = no limit")
    try:
        daily_minutes, validity_hours = int(daily_minutes or 0), int(validity_hours or 0)
    except ValueError:
        raise HubsError("minutes and hours must be whole numbers") from None
    if not 0 <= daily_minutes <= 1440:
        raise HubsError("daily minutes: 0 (no limit) to 1440")
    if not 0 <= validity_hours <= 8760:
        raise HubsError("validity hours: 0 (no expiry) to 8760")
    con = site_db(site_id)
    with tx(con):
        t = now()
        con.execute("""INSERT INTO hubs_plans(name,label,rate,daily_minutes,validity_hours,created_at,updated_at)
                       VALUES(?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET label=excluded.label, rate=excluded.rate,
                       daily_minutes=excluded.daily_minutes, validity_hours=excluded.validity_hours,
                       updated_at=excluded.updated_at""", (name, label, rate, daily_minutes, validity_hours, t, t))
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
        SUM(u.status='disabled') AS disabled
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
        sess = con.execute("SELECT acctsessionid, framedipaddress FROM radacct WHERE username=? AND acctstoptime IS NULL",
                           (username,)).fetchall()
        for s in sess:
            con.execute("INSERT INTO hubs_kicks(username,acctsessionid,framedip,requested_by,created_at) VALUES(?,?,?,?,?)",
                        (username, s[0], s[1], actor, now()))
    con.close()
    return len(sess)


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

PHONE_RE = re.compile(r"^\+?[0-9][0-9 ()-]{7,18}$")
NAME_RE = re.compile(r"^[^\x00-\x1f<>]{2,60}$")
MAX_PENDING = 50


def normalize_phone(raw: str) -> str:
    """'+255 712 345 678', '0712345678', '255712345678' -> '255712345678' (Tanzania default)."""
    raw = (raw or "").strip()
    if not PHONE_RE.match(raw):
        raise HubsError("enter a valid phone number, e.g. 0712 345 678")
    d = re.sub(r"\D", "", raw)
    if d.startswith("0") and len(d) == 10:
        d = "255" + d[1:]
    if not 9 <= len(d) <= 15:
        raise HubsError("enter a valid phone number, e.g. 0712 345 678")
    return d


def suggest_username(phone: str) -> str:
    return "0" + phone[3:] if phone.startswith("255") and len(phone) == 12 else phone


def register(site_id: str, name: str, phone: str, note: str = "", mac: str = "") -> str:
    """Store a pending request. Returns the secret status token (only its hash is stored)."""
    name = (name or "").strip()
    if not NAME_RE.match(name):
        raise HubsError("enter your name (2-60 characters)")
    phone = normalize_phone(phone)
    note = re.sub(r"[\x00-\x1f<>]", "", note or "").strip()[:100]
    mac = canonical_username(mac) if mac else ""
    if mac and not MAC_RE.match(mac):
        mac = ""
    token = secrets.token_urlsafe(24)
    con = site_db(site_id)
    with tx(con):
        if con.execute("SELECT COUNT(*) FROM hubs_registrations WHERE status='pending'").fetchone()[0] >= MAX_PENDING:
            raise HubsError("registration is busy right now; please ask the reception")
        if con.execute("SELECT 1 FROM hubs_registrations WHERE phone=? AND status='pending'", (phone,)).fetchone():
            raise HubsError("this phone number already has a request waiting for approval")
        con.execute("""INSERT INTO hubs_registrations(token_hash,name,phone,note,mac,created_at) VALUES(?,?,?,?,?,?)""",
                    (_th(token), name, phone, note, mac, now()))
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
    username = canonical_username(username or suggest_username(r["phone"]))
    if MAC_RE.match(username):
        raise HubsError("choose a username, not a MAC address")
    pw = user_add(site_id, username, None, f"{r['name']} · {r['phone']} (self-registered)"[:200], plan)
    con = site_db(site_id)
    with tx(con):
        con.execute("""UPDATE hubs_registrations SET status='approved', username=?, pw_once=?, decided_at=?, decided_by=?
                       WHERE id=?""", (username, pw, now(), actor, reg_id))
    con.close()
    return username, pw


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
    username = (username or "").strip()
    validate_user_password(new or "")
    if new == current:
        raise HubsError("the new password must be different")
    con = site_db(site_id)
    with tx(con):
        u = con.execute("SELECT kind, status FROM hubs_users WHERE username=?", (username,)).fetchone()
        pw = con.execute("SELECT value FROM radcheck WHERE username=? AND attribute='Cleartext-Password'", (username,)).fetchone()
        ok = bool(u and pw and u["kind"] == "user" and u["status"] == "active"
                  and hmac.compare_digest((pw[0] or "").encode(), (current or "").encode()))
        if not ok:
            raise HubsError("username or current password is wrong")
        _set_password(con, username, new)
        con.execute("UPDATE hubs_users SET updated_at=? WHERE username=?", (now(), username))
    con.close()
