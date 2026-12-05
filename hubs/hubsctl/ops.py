"""Plans, vouchers, monitoring and reports for one site (stdlib only).

Shared by the CLI and the admin website. All writes go to the site's own SQLite DB;
FreeRADIUS reads plans live (no restart), except that the daily/expiry counters need the
sqlcounter modules shipped in the RADIUS templates.
"""
from __future__ import annotations

import csv
import io
import secrets
import time

from .core import (HubsError, PLAN_RE, RATE_RE, STANDARD_PLAN, _insert_user, canonical_username, now,
                   refresh_site_policy, site_db, tx)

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


