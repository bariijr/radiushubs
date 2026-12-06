"""Hubs core: state, validation, rendering. Python 3 stdlib only.

State lives under HUBS_VAR (default: <hubs>/var), never in git:
  control/hubs.db            sites, tenants, admins, sessions, audit, settings
  sites/<id>/secret          RADIUS shared secret (0600)
  sites/<id>/db/radius.db    FreeRADIUS SQLite: users, accounting, post-auth (0600)
  sites/<id>/raddb/          rendered FreeRADIUS config (0700), raddb.lkg = last known good
  sites/<id>/routeros/       rendered RouterOS script (contains the secret, 0600)
  compose.yml                rendered Docker Compose project "hubs"
"""
from __future__ import annotations

import contextlib
import csv
import fcntl
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import string
import time
from pathlib import Path

HUBS_DIR = Path(__file__).resolve().parent.parent
VAR = Path(os.environ.get("HUBS_VAR", HUBS_DIR / "var"))
TEMPLATES = HUBS_DIR / "radius" / "templates"

SITE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._@:+-]{1,64}$")
# Staff devices sign in by MAC (HotSpot login-by=mac, mac-as-username-and-password):
# the router sends User-Name = User-Password = "AA:BB:CC:DD:EE:FF" and
# Calling-Station-Id = the same MAC. Hubs stores device accounts in exactly that form.
MAC_RE = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")
_MAC_IN = (re.compile(r"^[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(\1[0-9A-Fa-f]{2}){4}$"),
           re.compile(r"^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}$"))
ADMIN_RE = re.compile(r"^[a-z0-9._-]{3,32}$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
PW_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o/1/l/i: easy to read out loud
DEFAULT_GROUP = "hubs-default"

DEFAULT_SETTINGS = {
    "project": "hubs",              # compose project / container name prefix
    "mode": "wg-easy",              # wg-easy | host
    "vpn_container": "wg-easy",
    "vpn_iface": "wg0",
    "vpn_cidr": "10.8.0.0/24",
    "net_name": "hubs-radius",
    "net_subnet": "172.31.250.0/24",
    "vpn_gw_ip": "172.31.250.2",
    "radius_image": "hubs-radius:3.2.7-1",
    "admin_image": "hubs-admin:1",
    "admin_network": "web-proxy",
    "interim_interval": "300",
    "uid": str(os.getuid()),
    "peer_check": "1",              # 0 only for tests / VPN on another host
    # Admin website sessions (Settings page). "tenant" covers every non-platform admin.
    "admin_idle_minutes_platform": "30", "admin_idle_minutes_tenant": "30",
    "admin_max_hours_platform": "12", "admin_max_hours_tenant": "12",
}


class HubsError(Exception):
    """Expected failure with an operator-facing message."""


# --------------------------------------------------------------------------- utils

def now() -> int:
    return int(time.time())


def write_private(path: Path, data: str, mode: int = 0o600) -> None:
    """Atomic write with restrictive permissions (tmp + fsync + rename)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


@contextlib.contextmanager
def config_lock():
    """Serialise config rendering / applying between CLI invocations."""
    private_dir(VAR)
    with open(VAR / ".lock", "a+") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise HubsError("another hubs command is changing configuration; retry in a moment")
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def gen_secret() -> str:
    # 32 chars, [A-Za-z0-9]: safe in clients.conf quotes and RouterOS strings.
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(32))


def gen_password(n: int = 8) -> str:
    return "".join(secrets.choice(PW_ALPHABET) for _ in range(n))


def hash_admin_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${dk.hex()}"


def verify_admin_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, dk = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=len(dk) // 2)
        return hmac.compare_digest(got.hex(), dk)
    except Exception:
        return False


DUMMY_HASH = hash_admin_password(secrets.token_hex(8))  # equalise timing for unknown users


# --------------------------------------------------------------------------- control DB

CONTROL_SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tenant_domains (domain TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id));
CREATE TABLE IF NOT EXISTS sites (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
  name TEXT NOT NULL, nas_ip TEXT NOT NULL UNIQUE, radius_alias TEXT NOT NULL UNIQUE,
  container_ip TEXT NOT NULL UNIQUE, hotspot_profile TEXT NOT NULL DEFAULT 'hsprof1',
  user_profile TEXT NOT NULL DEFAULT 'hubs-1dev', wg_iface TEXT NOT NULL DEFAULT 'wireguard1',
  admin_peers TEXT NOT NULL DEFAULT '', links TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admins (
  username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('platform','site')),
  sites TEXT NOT NULL DEFAULT '', disabled INTEGER NOT NULL DEFAULT 0,
  failed INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, csrf TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
  site TEXT, action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE TABLE IF NOT EXISTS site_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, site_id TEXT NOT NULL, name TEXT NOT NULL,
  nas_ip TEXT NOT NULL, radius_alias TEXT NOT NULL, hotspot_profile TEXT NOT NULL DEFAULT 'hsprof1',
  wg_iface TEXT NOT NULL DEFAULT 'wireguard1', admin_peers TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','done','failed','cancelled')),
  error TEXT NOT NULL DEFAULT '', requested_by TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
"""


_CONTROL_COLUMNS = {
    "admin_sessions": [("last_seen", "INTEGER NOT NULL DEFAULT 0")],
    "tenants": [("slug", "TEXT NOT NULL DEFAULT ''"), ("display_name", "TEXT NOT NULL DEFAULT ''"),
                ("contact_phone", "TEXT NOT NULL DEFAULT ''"), ("contact_email", "TEXT NOT NULL DEFAULT ''"),
                ("logo_mime", "TEXT NOT NULL DEFAULT ''"), ("logo_b64", "TEXT NOT NULL DEFAULT ''"),
                ("updated_at", "INTEGER NOT NULL DEFAULT 0")],
    "admins": [("tenant", "TEXT NOT NULL DEFAULT ''")],
    "site_requests": [("tenant_id", "TEXT NOT NULL DEFAULT ''"), ("tenant_slug", "TEXT NOT NULL DEFAULT ''"),
                      ("tenant_name", "TEXT NOT NULL DEFAULT ''")],
}


def _migrate_control(con) -> None:
    for table, cols in _CONTROL_COLUMNS.items():
        have = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
        for name, decl in cols:
            if name not in have:
                con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
    con.execute("UPDATE tenants SET slug=id WHERE slug=''")
    con.execute("CREATE UNIQUE INDEX IF NOT EXISTS tenant_slug ON tenants(slug)")


def _connect(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(path, timeout=10, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout=10000")
    con.execute("PRAGMA foreign_keys=ON")
    return con


_MIGRATED = False


def control_path() -> Path:
    return VAR / "control" / "hubs.db"


def control(create: bool = False) -> sqlite3.Connection:
    p = control_path()
    if not p.exists():
        if not create:
            raise HubsError(f"no Hubs state at {VAR}; run `./hubs setup` first")
        private_dir(p.parent)
        os.close(os.open(p, os.O_CREAT | os.O_WRONLY, 0o600))
    con = _connect(p)
    global _MIGRATED
    if create or not _MIGRATED:
        if create:
            con.execute("PRAGMA journal_mode=WAL")
        con.executescript(CONTROL_SCHEMA)
        _migrate_control(con)
        _MIGRATED = True
    if create:
        for k, v in DEFAULT_SETTINGS.items():
            con.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (k, v))
    return con


@contextlib.contextmanager
def tx(con: sqlite3.Connection):
    con.execute("BEGIN IMMEDIATE")
    try:
        yield con
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise


def settings(con) -> dict:
    s = dict(DEFAULT_SETTINGS)
    s.update({r["key"]: r["value"] for r in con.execute("SELECT key,value FROM settings")})
    return s


def session_limits(con, role: str) -> tuple[int, int]:
    """(idle minutes, max hours) for an admin role, clamped to sane bounds."""
    cfg, k = settings(con), ("platform" if role == "platform" else "tenant")
    def num(key, lo, hi, dflt):
        try:
            return min(hi, max(lo, int(cfg[key])))
        except (KeyError, ValueError):
            return dflt
    return num(f"admin_idle_minutes_{k}", 5, 1440, 30), num(f"admin_max_hours_{k}", 1, 72, 12)


def audit(con, actor: str, action: str, site: str | None = None, detail: str = "") -> None:
    """Admin-change record. Callers must never pass passwords, secrets or packet data."""
    con.execute("INSERT INTO audit(ts,actor,site,action,detail) VALUES(?,?,?,?,?)",
                (now(), actor, site, action, detail[:500]))


def sites(con) -> list[sqlite3.Row]:
    return list(con.execute("SELECT * FROM sites ORDER BY created_at, id"))


def get_site(con, site_id: str) -> sqlite3.Row:
    r = con.execute("SELECT * FROM sites WHERE id=?", (site_id,)).fetchone()
    if not r:
        raise HubsError(f"unknown site '{site_id}' (see `./hubs site list`)")
    return r


# --------------------------------------------------------------------------- site DB

SITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS radcheck (id INTEGER PRIMARY KEY AUTOINCREMENT, username varchar(64) NOT NULL default '',
  attribute varchar(64) NOT NULL default '', op char(2) NOT NULL DEFAULT '==', value varchar(253) NOT NULL default '');
CREATE INDEX IF NOT EXISTS check_username ON radcheck(username);
CREATE TABLE IF NOT EXISTS radreply (id INTEGER PRIMARY KEY AUTOINCREMENT, username varchar(64) NOT NULL default '',
  attribute varchar(64) NOT NULL default '', op char(2) NOT NULL DEFAULT '=', value varchar(253) NOT NULL default '');
CREATE INDEX IF NOT EXISTS reply_username ON radreply(username);
CREATE TABLE IF NOT EXISTS radgroupcheck (id INTEGER PRIMARY KEY AUTOINCREMENT, groupname varchar(64) NOT NULL default '',
  attribute varchar(64) NOT NULL default '', op char(2) NOT NULL DEFAULT '==', value varchar(253) NOT NULL default '');
CREATE INDEX IF NOT EXISTS check_groupname ON radgroupcheck(groupname);
CREATE TABLE IF NOT EXISTS radgroupreply (id INTEGER PRIMARY KEY AUTOINCREMENT, groupname varchar(64) NOT NULL default '',
  attribute varchar(64) NOT NULL default '', op char(2) NOT NULL DEFAULT '=', value varchar(253) NOT NULL default '');
CREATE INDEX IF NOT EXISTS reply_groupname ON radgroupreply(groupname);
CREATE TABLE IF NOT EXISTS radusergroup (id INTEGER PRIMARY KEY AUTOINCREMENT, username varchar(64) NOT NULL default '',
  groupname varchar(64) NOT NULL default '', priority int(11) NOT NULL default '1');
CREATE INDEX IF NOT EXISTS usergroup_username ON radusergroup(username);
CREATE TABLE IF NOT EXISTS radacct (radacctid INTEGER PRIMARY KEY AUTOINCREMENT, acctsessionid varchar(64) NOT NULL default '',
  acctuniqueid varchar(32) NOT NULL default '', username varchar(64) NOT NULL default '', realm varchar(64) default '',
  nasipaddress varchar(15) NOT NULL default '', nasportid varchar(32) default NULL, nasporttype varchar(32) default NULL,
  acctstarttime datetime NULL default NULL, acctupdatetime datetime NULL default NULL, acctstoptime datetime NULL default NULL,
  acctinterval int(12) default NULL, acctsessiontime int(12) default NULL, acctauthentic varchar(32) default NULL,
  connectinfo_start varchar(128) default NULL, connectinfo_stop varchar(128) default NULL,
  acctinputoctets bigint(20) default NULL, acctoutputoctets bigint(20) default NULL,
  calledstationid varchar(50) NOT NULL default '', callingstationid varchar(50) NOT NULL default '',
  acctterminatecause varchar(32) NOT NULL default '', servicetype varchar(32) default NULL,
  framedprotocol varchar(32) default NULL, framedipaddress varchar(15) NOT NULL default '',
  framedipv6address varchar(45) NOT NULL default '', framedipv6prefix varchar(45) NOT NULL default '',
  framedinterfaceid varchar(44) NOT NULL default '', delegatedipv6prefix varchar(45) NOT NULL default '', class varchar(64) default NULL);
CREATE UNIQUE INDEX IF NOT EXISTS acctuniqueid ON radacct(acctuniqueid);
CREATE INDEX IF NOT EXISTS acct_username ON radacct(username);
CREATE INDEX IF NOT EXISTS acct_stop ON radacct(acctstoptime);
CREATE TABLE IF NOT EXISTS radpostauth (id INTEGER PRIMARY KEY AUTOINCREMENT, username varchar(64) NOT NULL default '',
  pass varchar(64) NOT NULL default '', reply varchar(32) NOT NULL default '', authdate timestamp NOT NULL, class varchar(64) default NULL);
CREATE INDEX IF NOT EXISTS radpostauth_username ON radpostauth(username);
CREATE TABLE IF NOT EXISTS nas (id INTEGER PRIMARY KEY AUTOINCREMENT, nasname varchar(128) NOT NULL, shortname varchar(32),
  type varchar(30) DEFAULT 'other', ports int(5), secret varchar(60) DEFAULT 'secret' NOT NULL, server varchar(64),
  community varchar(50), description varchar(200) DEFAULT 'RADIUS Client');
CREATE TABLE IF NOT EXISTS nasreload (nasipaddress varchar(15) PRIMARY KEY, reloadtime datetime NOT NULL);
CREATE TABLE IF NOT EXISTS hubs_users (username TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS hubs_plans (name TEXT PRIMARY KEY, label TEXT NOT NULL,
  rate TEXT NOT NULL DEFAULT '', daily_minutes INTEGER NOT NULL DEFAULT 0,
  validity_hours INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS hubs_kicks (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
  acctsessionid TEXT NOT NULL DEFAULT '', framedip TEXT NOT NULL DEFAULT '', requested_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, done_at INTEGER, result TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS acct_start ON radacct(acctstarttime);
CREATE TABLE IF NOT EXISTS hubs_aliases (identifier TEXT PRIMARY KEY, username TEXT NOT NULL, kind TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS alias_user ON hubs_aliases(username);
CREATE TABLE IF NOT EXISTS hubs_dnsdaily (day TEXT NOT NULL, username TEXT NOT NULL, domain TEXT NOT NULL,
  category TEXT NOT NULL, hits INTEGER NOT NULL, PRIMARY KEY (day, username, domain));
CREATE INDEX IF NOT EXISTS dns_user ON hubs_dnsdaily(username, day);
CREATE TABLE IF NOT EXISTS hubs_branding (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hubs_registrations (id INTEGER PRIMARY KEY AUTOINCREMENT, token_hash TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL, phone TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', mac TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','collected','rejected')),
  username TEXT NOT NULL DEFAULT '', pw_once TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, decided_at INTEGER, decided_by TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS reg_status ON hubs_registrations(status);
"""

# Columns added after the first release (ALTER TABLE on existing site databases).
_SITE_COLUMNS = {"hubs_users": [("kind", "TEXT NOT NULL DEFAULT 'user'"),
                                ("plan", "TEXT NOT NULL DEFAULT 'standard'"),
                                ("batch", "TEXT NOT NULL DEFAULT ''"),
                                ("first_name", "TEXT NOT NULL DEFAULT ''"),
                                ("middle_name", "TEXT NOT NULL DEFAULT ''"),
                                ("last_name", "TEXT NOT NULL DEFAULT ''"),
                                ("phone", "TEXT NOT NULL DEFAULT ''"),
                                ("email", "TEXT NOT NULL DEFAULT ''")]}
_SITE_COLUMNS["hubs_registrations"] = [("first_name", "TEXT NOT NULL DEFAULT ''"), ("middle_name", "TEXT NOT NULL DEFAULT ''"),
                                       ("last_name", "TEXT NOT NULL DEFAULT ''"), ("email", "TEXT NOT NULL DEFAULT ''")]
_SITE_COLUMNS["hubs_kicks"] = [("typed", "TEXT NOT NULL DEFAULT ''")]
_SITE_COLUMNS["hubs_plans"] = [("data_mb", "INTEGER NOT NULL DEFAULT 0"), ("price", "INTEGER NOT NULL DEFAULT 0"),
                               ("devices", "INTEGER NOT NULL DEFAULT 1"), ("window_days", "TEXT NOT NULL DEFAULT ''"),
                               ("window_from", "TEXT NOT NULL DEFAULT ''"), ("window_to", "TEXT NOT NULL DEFAULT ''"),
                               ("burst", "TEXT NOT NULL DEFAULT ''"), ("data_period", "TEXT NOT NULL DEFAULT 'total'")]
_SITE_MIGRATED: set[str] = set()
STANDARD_PLAN = "standard"
PLAN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,23}$")
RATE_RE = re.compile(r"^\d{1,6}[kM]/\d{1,6}[kM]$")


def _migrate_site(con, key: str) -> None:
    if key in _SITE_MIGRATED:
        return
    con.executescript(SITE_SCHEMA)
    for table, cols in _SITE_COLUMNS.items():
        have = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
        for name, decl in cols:
            if name not in have:
                con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
    t = now()
    con.execute("INSERT OR IGNORE INTO hubs_plans(name,label,rate,daily_minutes,validity_hours,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?)", (STANDARD_PLAN, "Standard (no limits)", "", 0, 0, t, t))
    for (u,) in con.execute("SELECT username FROM hubs_users WHERE kind='user'").fetchall():
        if MAC_RE.match(u):
            con.execute("UPDATE hubs_users SET kind='device' WHERE username=?", (u,))
    _SITE_MIGRATED.add(key)


def site_dir(site_id: str) -> Path:
    return VAR / "sites" / site_id


def site_db(site_id: str, create: bool = False) -> sqlite3.Connection:
    d = site_dir(site_id) / "db"
    p = d / "radius.db"
    if not p.exists():
        if not create:
            raise HubsError(f"site '{site_id}' has no database; run `./hubs setup` or `./hubs site add`")
        private_dir(d)
        os.close(os.open(p, os.O_CREAT | os.O_WRONLY, 0o600))
    con = _connect(p)
    if create:
        con.execute("PRAGMA journal_mode=WAL")
    _migrate_site(con, str(p))
    return con


DATA_PERIODS = ("total", "daily", "weekly", "monthly")
DATA_ATTR = {"total": "Hubs-Max-Data-MB", "daily": "Hubs-Max-Data-Daily-MB", "weekly": "Hubs-Max-Data-Weekly-MB",
             "monthly": "Hubs-Max-Data-Monthly-MB"}


def period_start(period: str, ts: float | None = None) -> int:
    """Epoch start of the current data period in local time (Africa/Dar_es_Salaam): midnight, Sunday midnight, the 1st."""
    from datetime import datetime, timedelta
    from zoneinfo import ZoneInfo
    d = datetime.fromtimestamp(ts or time.time(), ZoneInfo("Africa/Dar_es_Salaam")).replace(hour=0, minute=0, second=0, microsecond=0)
    if period == "weekly":
        d -= timedelta(days=(d.weekday() + 1) % 7)
    elif period == "monthly":
        d = d.replace(day=1)
    return int(d.timestamp()) if period != "total" else 0


def _kbit(v: str) -> int:
    return int(v[:-1]) * (1000 if v[-1] == "M" else 1)


def rate_limit_value(rate: str, burst: str = "") -> str:
    """MikroTik rate-limit string. With a burst: 'rx/tx burst-rx/burst-tx threshold-rx/threshold-tx 8/8'
    (threshold = 3/4 of the normal rate, burst lasts 8 seconds)."""
    if not (rate and burst):
        return rate
    thr = "/".join(f"{_kbit(x) * 3 // 4}k" for x in rate.split("/"))
    return f"{rate} {burst} {thr} 8/8"


def plan_group(plan: str) -> str:
    """RADIUS group for a plan. The standard plan keeps the original group name."""
    return DEFAULT_GROUP if plan == STANDARD_PLAN else f"plan-{plan}"


def _write_plan_group(con, plan: sqlite3.Row, user_profile: str, interim: int) -> None:
    g = plan_group(plan["name"])
    con.execute("DELETE FROM radgroupcheck WHERE groupname=?", (g,))
    con.execute("DELETE FROM radgroupreply WHERE groupname=?", (g,))
    devices = int(plan["devices"] or 1)
    checks = [("Simultaneous-Use", str(devices))]
    if plan["data_mb"]:
        # sqlcounter: one counter per period (reset at local midnight / Sunday / the 1st), or total since account creation
        checks.append((DATA_ATTR.get(plan["data_period"], "Hubs-Max-Data-MB"), str(plan["data_mb"])))
    if plan["window_from"] and plan["window_to"]:
        checks.append(("Login-Time", f"{plan['window_days'] or 'Al'}{plan['window_from']}-{plan['window_to']}"))
    if plan["daily_minutes"]:
        checks.append(("Max-Daily-Session", str(plan["daily_minutes"] * 60)))   # sqlcounter dailycounter
    if plan["validity_hours"]:
        checks.append(("Expire-After", str(plan["validity_hours"] * 3600)))     # sqlcounter expire_on_login
    # More than one device needs a router user profile with shared-users=N (Plans page prints the commands).
    replies = [("Mikrotik-Group", user_profile if devices == 1 else f"{user_profile}-d{devices}"), ("Acct-Interim-Interval", str(interim))]
    if plan["rate"]:
        replies.append(("Mikrotik-Rate-Limit", rate_limit_value(plan["rate"], plan["burst"])))
    for a, v in checks:
        con.execute("INSERT INTO radgroupcheck(groupname,attribute,op,value) VALUES(?,?,?,?)", (g, a, ":=", v))
    for a, v in replies:
        con.execute("INSERT INTO radgroupreply(groupname,attribute,op,value) VALUES(?,?,?,?)", (g, a, ":=", v))


def ensure_site_policy(site_id: str, user_profile: str, interim: int) -> None:
    """Group policy per plan: one concurrent session, MikroTik user profile, interim interval,
    plus the plan's speed, daily minutes and validity."""
    con = site_db(site_id, create=True)
    with tx(con):
        for plan in con.execute("SELECT * FROM hubs_plans").fetchall():
            _write_plan_group(con, plan, user_profile, interim)
    con.close()


def refresh_site_policy(site_id: str) -> None:
    con = control()
    site, cfg = get_site(con, site_id), settings(con)
    con.close()
    ensure_site_policy(site_id, site["user_profile"], int(cfg["interim_interval"]))


# --------------------------------------------------------------------------- users

def normalize_mac(s: str) -> str | None:
    """'aa-bb-cc-dd-ee-ff', 'aa:bb:..' or 'aabb.ccdd.eeff' -> 'AA:BB:CC:DD:EE:FF'; else None."""
    s = (s or "").strip()
    if not any(r.match(s) for r in _MAC_IN):
        return None
    h = re.sub(r"[^0-9A-Fa-f]", "", s).upper()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def canonical_username(u: str) -> str:
    """MAC-looking names become the router's form; everything else is unchanged."""
    return normalize_mac(u) or (u or "").strip()


def is_device(u: str) -> bool:
    return bool(MAC_RE.match(u or ""))


def validate_username(u: str) -> str:
    if not USERNAME_RE.match(u or ""):
        raise HubsError(f"invalid username {u!r}: use 1-64 of A-Z a-z 0-9 . _ @ - : (or a MAC address)")
    return u


def validate_user_password(pw: str) -> str:
    if not (6 <= len(pw) <= 64) or any(ord(c) < 33 or ord(c) > 126 for c in pw):
        raise HubsError("password must be 6-64 printable ASCII characters without spaces")
    return pw


def _set_password(con, username: str, pw: str) -> None:
    con.execute("DELETE FROM radcheck WHERE username=? AND attribute='Cleartext-Password'", (username,))
    con.execute("INSERT INTO radcheck(username,attribute,op,value) VALUES(?,?,?,?)",
                (username, "Cleartext-Password", ":=", pw))


def _require_plan(con, plan: str) -> str:
    plan = (plan or STANDARD_PLAN).strip().lower()
    if not con.execute("SELECT 1 FROM hubs_plans WHERE name=?", (plan,)).fetchone():
        raise HubsError(f"no plan '{plan}' at this site")
    return plan


def _insert_user(con, username: str, pw: str, note: str, plan: str, kind: str, batch: str = "") -> None:
    t = now()
    con.execute("INSERT INTO hubs_users(username,note,status,created_at,updated_at,kind,plan,batch) VALUES(?,?,?,?,?,?,?,?)",
                (username, note[:200], "active", t, t, kind, plan, batch))
    _set_password(con, username, pw)
    con.execute("INSERT INTO radusergroup(username,groupname,priority) VALUES(?,?,1)", (username, plan_group(plan)))


def user_add(site_id: str, username: str, password: str | None = None, note: str = "",
             plan: str = STANDARD_PLAN) -> str:
    username = validate_username(canonical_username(username))
    if is_device(username):
        pw = username  # MAC sign-in: the router sends the MAC as the password too
    else:
        pw = validate_user_password(password) if password else gen_password()
    con = site_db(site_id)
    with tx(con):
        plan = _require_plan(con, plan)
        if con.execute("SELECT 1 FROM hubs_users WHERE username=?", (username,)).fetchone():
            raise HubsError(f"user '{username}' already exists at site '{site_id}'")
        _insert_user(con, username, pw, note, plan, "device" if is_device(username) else "user")
    con.close()
    return pw


def user_set_plan(site_id: str, username: str, plan: str) -> None:
    username = canonical_username(username)
    con = site_db(site_id)
    with tx(con):
        plan = _require_plan(con, plan)
        if not con.execute("SELECT 1 FROM hubs_users WHERE username=?", (username,)).fetchone():
            raise HubsError(f"no user '{username}' at site '{site_id}'")
        con.execute("UPDATE hubs_users SET plan=?, updated_at=? WHERE username=?", (plan, now(), username))
        con.execute("DELETE FROM radusergroup WHERE username=?", (username,))
        con.execute("INSERT INTO radusergroup(username,groupname,priority) VALUES(?,?,1)", (username, plan_group(plan)))
    con.close()


def user_set_status(site_id: str, username: str, status: str) -> None:
    username = canonical_username(username)
    con = site_db(site_id)
    with tx(con):
        if not con.execute("SELECT 1 FROM hubs_users WHERE username=?", (username,)).fetchone():
            raise HubsError(f"no user '{username}' at site '{site_id}'")
        con.execute("UPDATE hubs_users SET status=?, updated_at=? WHERE username=?", (status, now(), username))
        con.execute("DELETE FROM radcheck WHERE username=? AND attribute='Auth-Type'", (username,))
        if status == "disabled":
            con.execute("INSERT INTO radcheck(username,attribute,op,value) VALUES(?,?,?,?)",
                        (username, "Auth-Type", ":=", "Reject"))
    con.close()


def user_reset(site_id: str, username: str, password: str | None = None) -> str:
    username = canonical_username(username)
    if is_device(username):
        pw = username  # device accounts always use the MAC as password
    else:
        pw = validate_user_password(password) if password else gen_password()
    con = site_db(site_id)
    with tx(con):
        if not con.execute("SELECT 1 FROM hubs_users WHERE username=?", (username,)).fetchone():
            raise HubsError(f"no user '{username}' at site '{site_id}'")
        _set_password(con, username, pw)
        con.execute("UPDATE hubs_users SET updated_at=? WHERE username=?", (now(), username))
    con.close()
    return pw


def user_delete(site_id: str, username: str) -> None:
    username = canonical_username(username)
    con = site_db(site_id)
    with tx(con):
        if not con.execute("SELECT 1 FROM hubs_users WHERE username=?", (username,)).fetchone():
            raise HubsError(f"no user '{username}' at site '{site_id}'")
        for t in ("radcheck", "radreply", "radusergroup", "hubs_aliases", "hubs_users"):
            con.execute(f"DELETE FROM {t} WHERE username=?", (username,))
    con.close()


def user_list(site_id: str, kinds: tuple[str, ...] | None = None) -> list[dict]:
    """Never returns password material."""
    con = site_db(site_id)
    where, args = "", ()
    if kinds:
        where, args = f"WHERE u.kind IN ({','.join('?' * len(kinds))})", tuple(kinds)
    rows = con.execute(f"""
      SELECT u.username, u.note, u.status, u.created_at, u.kind, u.plan, u.batch,
        u.first_name, u.middle_name, u.last_name, u.phone, u.email,
        (SELECT MAX(authdate) FROM radpostauth p WHERE p.username=u.username AND p.reply='Access-Accept') AS last_ok,
        (SELECT COUNT(*) FROM radacct a WHERE a.username=u.username AND a.acctstoptime IS NULL) AS online,
        (SELECT MIN(acctstarttime) FROM radacct a WHERE a.username=u.username) AS first_use
      FROM hubs_users u {where} ORDER BY u.username""", args).fetchall()
    con.close()
    return [dict(r) for r in rows]


IMPORT_COLUMNS = ["username", "password", "plan", "status", "first_name", "middle_name", "last_name", "phone", "email", "note"]
PERSON_FIELDS = ("first_name", "middle_name", "last_name", "phone", "email")


def export_users_csv(site_id: str) -> str:
    """All users and devices (not vouchers) as an import template. Never includes passwords:
    a blank password on re-upload means 'unchanged'."""
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(IMPORT_COLUMNS)
    for u in user_list(site_id, ("user", "device")):
        note = u["note"]
        def safe(v):
            v = v or ""
            return ("'" + v) if v and v[0] in "=+-@" else v
        w.writerow([u["username"], "", u["plan"], u["status"], safe(u["first_name"]), safe(u["middle_name"]), safe(u["last_name"]),
                    safe(u["phone"]), safe(u["email"]), safe(note)])
    return out.getvalue()


def parse_import_csv(site_id: str, text: str) -> list[dict]:
    """Validate every row before anything is written. Columns: username,password,plan,status,note
    (or mac,note for devices). New usernames are added; existing ones are updated (plan, status,
    note; password only when filled in). Raises HubsError listing all bad rows."""
    rdr = csv.DictReader(io.StringIO(text))
    heads = [f.strip().lower() for f in (rdr.fieldnames or [])]
    if "username" not in heads and "mac" not in heads and "first_name" not in heads:
        raise HubsError("CSV needs a header row with at least: username[,password,plan,status,first_name,middle_name,last_name,phone,email,note]  (or for devices: mac[,note])")
    from . import identity
    con = site_db(site_id)
    existing = {r[0]: r[1] for r in con.execute("SELECT username, kind FROM hubs_users")}
    plans = {r[0] for r in con.execute("SELECT name FROM hubs_plans")}
    alias_owner = {r[0]: r[1] for r in con.execute("SELECT identifier, username FROM hubs_aliases")}
    con.close()
    rows, errors, seen, seen_alias = [], [], set(), {}
    for i, raw in enumerate(rdr, start=2):
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items() if k}
        if not any(r.values()):
            continue
        u = canonical_username(r.get("username") or r.get("mac", ""))
        person = {k: r.get(k, "") for k in PERSON_FIELDS}
        if not u and person["first_name"] and person["last_name"]:
            u = identity.suggest_username(person["first_name"], person["last_name"], lambda x: x in existing or x in seen)
        pw, note = r.get("password", ""), r.get("note") or r.get("name", "")
        plan, status = (r.get("plan") or "").lower(), (r.get("status") or "").lower()
        try:
            if r.get("mac") and not r.get("username") and not is_device(u):
                raise HubsError(f"not a MAC address: {r.get('mac')!r}")
            validate_username(u)
            if any(person.values()):
                if is_device(u):
                    raise HubsError("devices have no personal details")
                if r.get("username"):
                    identity.username_ok_for_people(u)
                person["first_name"] = identity.clean_name(person["first_name"], "first_name")
                person["middle_name"] = identity.clean_name(person["middle_name"], "middle_name")
                person["last_name"] = identity.clean_name(person["last_name"], "last_name")
                person["phone"] = identity.normalize_phone(person["phone"]) if person["phone"] else ""
                person["email"] = identity.normalize_email(person["email"]) if person["email"] else ""
                if existing.get(u) is None and not (person["phone"] or person["email"]):
                    raise HubsError("a new person needs a phone or an email")
                for ident in ([person["phone"]] if person["phone"] else []) + ([person["email"]] if person["email"] else []):
                    owner = alias_owner.get(ident) or seen_alias.get(ident)
                    if owner and owner != u:
                        raise HubsError(f"{ident} already belongs to another account")
                    seen_alias[ident] = u
            if existing.get(u) == "voucher":
                raise HubsError(f"{u!r} is a voucher code; manage it on the Vouchers page")
            if is_device(u):
                pw = ""  # devices always use their MAC
            elif pw:
                validate_user_password(pw)
            if plan and plan not in plans:
                raise HubsError(f"unknown plan {plan!r} (plans: {', '.join(sorted(plans))})")
            if status and status not in ("active", "disabled"):
                raise HubsError(f"status must be active or disabled, not {status!r}")
        except HubsError as e:
            errors.append(f"line {i}: {e}")
            continue
        if u in seen:
            errors.append(f"line {i}: duplicate username {u!r} in file")
        seen.add(u)
        rows.append({"username": u, "password": pw, "note": note[:200], "plan": plan, "status": status,
                     "action": "update" if u in existing else "add", **person})
    if errors:
        raise HubsError("import rejected, nothing written:\n  " + "\n  ".join(errors[:50]))
    if not rows:
        raise HubsError("CSV has no data rows")
    return rows


def import_users(site_id: str, rows: list[dict]) -> list[tuple[str, str]]:
    """All-or-nothing. Returns (username, generated_password) for new users without a password."""
    generated = []
    con = site_db(site_id)
    with tx(con):
        t = now()
        for r in rows:
            u = r["username"]
            plan = _require_plan(con, r.get("plan") or STANDARD_PLAN) if (r.get("plan") or r["action"] == "add") else ""
            if r["action"] == "add":
                if is_device(u):
                    pw = u
                else:
                    pw = r["password"] or gen_password()
                    if not r["password"]:
                        generated.append((u, pw))
                _insert_user(con, u, pw, r["note"], plan, "device" if is_device(u) else "user")
                if any(r.get(k) for k in PERSON_FIELDS):
                    from . import identity
                    identity.set_identity(con, u, r["first_name"], r["middle_name"], r["last_name"], r["phone"], r["email"])
                if r.get("status") == "disabled":
                    con.execute("INSERT INTO radcheck(username,attribute,op,value) VALUES(?,?,?,?)",
                                (u, "Auth-Type", ":=", "Reject"))
                    con.execute("UPDATE hubs_users SET status='disabled' WHERE username=?", (u,))
                continue
            # update existing
            con.execute("UPDATE hubs_users SET note=?, updated_at=? WHERE username=?", (r["note"], t, u))
            if any(r.get(k) for k in PERSON_FIELDS):
                from . import identity
                cur = con.execute("SELECT first_name, middle_name, last_name, phone, email FROM hubs_users WHERE username=?", (u,)).fetchone()
                identity.set_identity(con, u, *(r.get(k) or cur[i] for i, k in enumerate(PERSON_FIELDS)))
            if plan:
                con.execute("UPDATE hubs_users SET plan=? WHERE username=?", (plan, u))
                con.execute("DELETE FROM radusergroup WHERE username=?", (u,))
                con.execute("INSERT INTO radusergroup(username,groupname,priority) VALUES(?,?,1)", (u, plan_group(plan)))
            if r["password"] and not is_device(u):
                _set_password(con, u, r["password"])
            if r.get("status"):
                con.execute("UPDATE hubs_users SET status=? WHERE username=?", (r["status"], u))
                con.execute("DELETE FROM radcheck WHERE username=? AND attribute='Auth-Type'", (u,))
                if r["status"] == "disabled":
                    con.execute("INSERT INTO radcheck(username,attribute,op,value) VALUES(?,?,?,?)",
                                (u, "Auth-Type", ":=", "Reject"))
    con.close()
    return generated


def site_stats(site_id: str) -> dict:
    try:
        con = site_db(site_id)
    except HubsError:
        return {"users": 0, "online": 0, "last_auth": None, "last_auth_result": None, "last_acct": None}
    r = con.execute("""SELECT
        (SELECT COUNT(*) FROM hubs_users) users,
        (SELECT COUNT(*) FROM radacct WHERE acctstoptime IS NULL) online,
        (SELECT authdate FROM radpostauth ORDER BY id DESC LIMIT 1) last_auth,
        (SELECT reply FROM radpostauth ORDER BY id DESC LIMIT 1) last_auth_result,
        (SELECT MAX(acctupdatetime) FROM radacct) last_acct""").fetchone()
    con.close()
    d = dict(r)
    if d["last_acct"] is not None:
        with contextlib.suppress(Exception):
            d["last_acct"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(d["last_acct"])))
    return d


def sessions(site_id: str, open_only: bool = True, limit: int = 50) -> list[dict]:
    con = site_db(site_id)
    q = ("SELECT username, acctsessionid, nasipaddress, callingstationid, framedipaddress, acctstarttime, "
         "acctupdatetime, acctstoptime, acctsessiontime, acctinputoctets, acctoutputoctets, acctterminatecause FROM radacct ")
    q += "WHERE acctstoptime IS NULL " if open_only else ""
    rows = con.execute(q + "ORDER BY radacctid DESC LIMIT ?", (limit,)).fetchall()
    con.close()
    return [dict(r) for r in rows]


def close_stale(site_id: str, older_than_s: int) -> int:
    """Close open sessions with no accounting update for older_than_s seconds (lost Stop)."""
    con = site_db(site_id)
    cutoff = now() - older_than_s
    with tx(con):
        cur = con.execute("UPDATE radacct SET acctstoptime=acctupdatetime, acctterminatecause='Hubs-Stale' "
                          "WHERE acctstoptime IS NULL AND CAST(acctupdatetime AS INTEGER) < ?", (cutoff,))
    con.close()
    return cur.rowcount


# --------------------------------------------------------------------------- validation of addresses

def validate_site_fields(con, *, site_id: str, nas_ip: str, alias: str, cfg: dict,
                         peers: set[str] | None, existing_id: str | None = None) -> None:
    if not SITE_ID_RE.match(site_id):
        raise HubsError(f"site id {site_id!r}: 3-32 chars, lowercase letters, digits, dashes")
    vpn = ipaddress.ip_network(cfg["vpn_cidr"])
    for label, val in (("NAS IP", nas_ip), ("RADIUS alias", alias)):
        try:
            ip = ipaddress.ip_address(val)
        except ValueError:
            raise HubsError(f"site {site_id}: {label} {val!r} is not an IPv4 address")
        if ip.version != 4 or ip not in vpn or ip in (vpn.network_address, vpn.broadcast_address):
            raise HubsError(f"site {site_id}: {label} {val} must be a host address inside {vpn}")
    if nas_ip == alias:
        raise HubsError(f"site {site_id}: NAS IP and RADIUS alias must differ (router peer != server alias)")
    for s in sites(con):
        if s["id"] == existing_id:
            continue
        for label, val in (("NAS IP", nas_ip), ("RADIUS alias", alias)):
            if val in (s["nas_ip"], s["radius_alias"]):
                raise HubsError(f"site {site_id}: {label} {val} already used by site '{s['id']}'")
    if peers is not None:
        gw = str(next(vpn.hosts()))
        if alias in peers or alias == gw:
            raise HubsError(f"site {site_id}: RADIUS alias {alias} collides with a WireGuard peer/server address")
        if nas_ip not in peers:
            raise HubsError(f"site {site_id}: NAS IP {nas_ip} is not assigned to any WireGuard peer "
                            f"(create the router's peer first, or pass --skip-peer-check if the VPN is elsewhere)")


def next_container_ip(con, cfg: dict) -> str:
    net = ipaddress.ip_network(cfg["net_subnet"])
    used = {s["container_ip"] for s in sites(con)} | {cfg["vpn_gw_ip"]}
    for i, h in enumerate(net.hosts()):
        if i < 10:
            continue  # .1 = docker gateway, .2 = VPN container, keep low range free
        if str(h) not in used:
            return str(h)
    raise HubsError("hubs network subnet is full")


def site_add(con, *, site_id, name, nas_ip, alias, tenant=None, tenant_name=None, slug=None, peers=None, actor="cli",
             hotspot_profile="hsprof1", user_profile="hubs-1dev", wg_iface="wireguard1", admin_peers="") -> None:
    cfg = settings(con)
    if con.execute("SELECT 1 FROM sites WHERE id=?", (site_id,)).fetchone():
        raise HubsError(f"site '{site_id}' already exists (repeat runs never overwrite; use `site set`)")
    validate_site_fields(con, site_id=site_id, nas_ip=nas_ip, alias=alias, cfg=cfg, peers=peers)
    for p in (hotspot_profile, user_profile):
        if not PROFILE_RE.match(p):
            raise HubsError(f"site {site_id}: invalid RouterOS profile name {p!r}")
    for p in filter(None, admin_peers.split(",")):
        ipaddress.ip_address(p)
    tenant = tenant or site_id
    with tx(con):
        t = now()
        from . import tenants as _tn
        _tn.ensure_tenant(con, tenant, tenant_name or name, slug)
        con.execute("""INSERT INTO sites(id,tenant_id,name,nas_ip,radius_alias,container_ip,hotspot_profile,
                       user_profile,wg_iface,admin_peers,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (site_id, tenant, name, nas_ip, alias, next_container_ip(con, cfg), hotspot_profile,
                     user_profile, wg_iface, admin_peers, t, t))
        audit(con, actor, "site.add", site_id, f"nas={nas_ip} alias={alias}")
    sec = site_dir(site_id) / "secret"
    private_dir(site_dir(site_id))
    if not sec.exists():
        write_private(sec, gen_secret())
    ensure_site_policy(site_id, user_profile, int(cfg["interim_interval"]))


def read_secret(site_id: str) -> str:
    p = site_dir(site_id) / "secret"
    if not p.exists():
        raise HubsError(f"site '{site_id}' secret missing at {p}; restore it from backup or run `site rotate-secret`")
    return p.read_text().strip()


# --------------------------------------------------------------------------- rendering

def render_raddb(site: sqlite3.Row, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(TEMPLATES, dest, ignore=shutil.ignore_patterns("*.tmpl"))
    clients = (TEMPLATES / "clients.conf.tmpl").read_text()
    clients = (clients.replace("__SITEVAR__", site["id"].replace("-", "_"))
               .replace("__SITE__", site["id"]).replace("__NAS_IP__", site["nas_ip"])
               .replace("__SECRET__", read_secret(site["id"])))
    write_private(dest / "clients.conf", clients)
    write_private(dest / "coa_secret", read_secret(site["id"]) + "\n")  # radclient -S for Disconnect-Request
    for root, dirs, files in os.walk(dest):
        os.chmod(root, 0o700)
        for f in files:
            os.chmod(os.path.join(root, f), 0o600)


def render_compose(con) -> str:
    cfg = settings(con)
    uid = cfg["uid"]
    lines = [
        "# Rendered by `./hubs render`. Do not edit: change state with the hubs CLI.",
        f"name: {cfg['project']}",
        "x-logging: &logging",
        "  driver: json-file",
        "  options: {max-size: \"10m\", max-file: \"3\"}",
        "services:",
    ]
    for s in sites(con):
        sid = s["id"]
        lines += [
            f"  radius-{sid}:",
            f"    image: {cfg['radius_image']}",
            f"    build: {{context: {HUBS_DIR / 'radius'}, args: {{HUBS_UID: \"{uid}\", HUBS_GID: \"{uid}\"}}}}",
            f"    container_name: {cfg['project']}_radius_{sid.replace('-', '_')}",
            "    restart: unless-stopped",
            "    cap_drop: [ALL]",
            "    cap_add: [NET_ADMIN, SETUID, SETGID, CHOWN]",
            "    security_opt: [\"no-new-privileges:true\"]",
            "    read_only: true",
            "    tmpfs: [/tmp]",
            "    mem_limit: 128m",
            "    logging: *logging",
            "    environment:",
            f"      HUBS_SITE: {sid}",
            f"      HUBS_NAS_IP: {s['nas_ip']}",
            f"      HUBS_VPN_GW: {cfg['vpn_gw_ip'] if cfg['mode'] == 'wg-easy' else ''}",
            f"      HUBS_UID: \"{uid}\"",
            "      TZ: Africa/Dar_es_Salaam",
            "    volumes:",
            f"      - {VAR}/sites/{sid}/raddb:/etc/freeradius:ro",
            f"      - {VAR}/sites/{sid}/db:/data",
            "    networks:",
            "      hubs-radius:",
            f"        ipv4_address: {s['container_ip']}",
        ]
        if cfg["mode"] == "host":
            lines += ["    ports:",
                      f"      - \"{s['radius_alias']}:1812:1812/udp\"",
                      f"      - \"{s['radius_alias']}:1813:1813/udp\""]
    lines += [
        "  admin:",
        f"    image: {cfg['admin_image']}",
        f"    build: {{context: {HUBS_DIR}, dockerfile: admin/Dockerfile}}",
        f"    container_name: {cfg['project']}_admin",
        "    restart: unless-stopped",
        f"    user: \"{uid}:{uid}\"",
        "    cap_drop: [ALL]",
        "    security_opt: [\"no-new-privileges:true\"]",
        "    read_only: true",
        "    tmpfs: [/tmp]",
        "    mem_limit: 96m",
        "    logging: *logging",
        "    environment:",
        "      HUBS_VAR: /var/hubs",
        "      HUBS_COOKIE_SECURE: \"1\"",
        "      TZ: EAT-3",
        *([f"    env_file: [{VAR}/admin.env]"] if (VAR / "admin.env").exists() else []),
        "    volumes:",
        f"      - {VAR}/control:/var/hubs/control",
    ]
    for s in sites(con):
        sid = s["id"]
        lines += [f"      - {VAR}/sites/{sid}/db:/var/hubs/sites/{sid}/db",
                  f"      - {VAR}/sites/{sid}/routeros:/var/hubs/sites/{sid}/routeros:ro"]
    lines += [
        "    networks: [admin-net]",
        "networks:",
        "  hubs-radius:",
        "    external: true",
        f"    name: {cfg['net_name']}",
        "  admin-net:",
        "    external: true",
        f"    name: {cfg['admin_network']}",
    ]
    return "\n".join(lines) + "\n"


def vpn_rules(con) -> list[list[str]]:
    """iptables commands for the VPN container's network namespace (wg-easy mode).

    - DNAT alias -> site container only when the source is that site's NAS /32.
    - Never masquerade traffic into the hubs network (keeps the NAS source IP).
    - Forward into the hubs network only DNATed RADIUS from the right NAS; drop the rest,
      including direct hits on container IPs from any peer.
    - From the hubs network back to the VPN: replies only.
    """
    cfg = settings(con)
    net, wg = cfg["net_subnet"], cfg["vpn_iface"]
    cmds = [
        ["iptables", "-t", "nat", "-N", "HUBS-DNAT"], ["iptables", "-t", "nat", "-F", "HUBS-DNAT"],
        ["iptables", "-N", "HUBS-IN"], ["iptables", "-F", "HUBS-IN"],
        ["iptables", "-N", "HUBS-OUT"], ["iptables", "-F", "HUBS-OUT"],
        ["iptables", "-t", "nat", "-N", "HUBS-SNAT"], ["iptables", "-t", "nat", "-F", "HUBS-SNAT"],
        # Replies to Disconnect-Requests sent from the containers come back in here.
        ["iptables", "-A", "HUBS-IN", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
    ]
    for s in sites(con):
        cmds.append(["iptables", "-t", "nat", "-A", "HUBS-DNAT", "-i", wg, "-s", f"{s['nas_ip']}/32",
                     "-d", f"{s['radius_alias']}/32", "-p", "udp", "-m", "multiport", "--dports", "1812,1813",
                     "-j", "DNAT", "--to-destination", s["container_ip"]])
        cmds.append(["iptables", "-A", "HUBS-IN", "-i", wg, "-s", f"{s['nas_ip']}/32", "-d", f"{s['container_ip']}/32",
                     "-p", "udp", "-m", "multiport", "--dports", "1812,1813",
                     "-m", "conntrack", "--ctorigdst", f"{s['radius_alias']}/32", "-j", "ACCEPT"])
    for s in sites(con):
        # Disconnect-Request (RFC 5176, UDP 3799) container -> its own router only, sent from the
        # site's RADIUS alias so the router (which only knows 10.8.0.x) accepts and routes it.
        cmds.append(["iptables", "-A", "HUBS-OUT", "-s", f"{s['container_ip']}/32", "-d", f"{s['nas_ip']}/32",
                     "-p", "udp", "--dport", "3799", "-j", "ACCEPT"])
        cmds.append(["iptables", "-t", "nat", "-A", "HUBS-SNAT", "-s", f"{s['container_ip']}/32", "-d", f"{s['nas_ip']}/32",
                     "-p", "udp", "--dport", "3799", "-j", "SNAT", "--to-source", s["radius_alias"]])
    cmds += [
        ["iptables", "-A", "HUBS-IN", "-j", "DROP"],
        ["iptables", "-A", "HUBS-OUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["iptables", "-A", "HUBS-OUT", "-j", "DROP"],
    ]
    # Hooks (inserted at the top, idempotently, by the caller).
    hooks = [
        ["-t", "nat", "PREROUTING", "-j", "HUBS-DNAT"],
        ["-t", "nat", "POSTROUTING", "-d", net, "-j", "ACCEPT"],
        ["-t", "nat", "POSTROUTING", "-s", net, "-j", "HUBS-SNAT"],
        ["FORWARD", "-d", net, "-j", "HUBS-IN"],
        ["FORWARD", "-s", net, "-j", "HUBS-OUT"],
    ]
    return cmds, hooks


DNS_RETENTION_DAYS = 90   # browsing (domain) data kept this long; the guest terms say so


def prune(site_id: str, postauth_days: int, acct_days: int) -> tuple[int, int]:
    """Retention: delete post-auth rows and CLOSED accounting rows older than N days."""
    con = site_db(site_id)
    with tx(con):
        a = con.execute("DELETE FROM radpostauth WHERE authdate < datetime('now', ?)", (f"-{postauth_days} days",)).rowcount
        b = con.execute("DELETE FROM radacct WHERE acctstoptime IS NOT NULL AND CAST(acctstoptime AS INTEGER) < ?",
                        (now() - acct_days * 86400,)).rowcount
        con.execute("DELETE FROM hubs_dnsdaily WHERE day < date('now', '+3 hours', ?)", (f"-{DNS_RETENTION_DAYS} days",))
    con.close()
    return a, b


# --------------------------------------------------------------------------- site requests (web -> server)

def _used_addresses(con) -> set[str]:
    used = set()
    for r in con.execute("SELECT nas_ip, radius_alias FROM sites UNION ALL "
                         "SELECT nas_ip, radius_alias FROM site_requests WHERE status='pending'"):
        used.update((r[0], r[1]))
    return used


def next_free_alias(con) -> str:
    cfg = settings(con)
    vpn = ipaddress.ip_network(cfg["vpn_cidr"])
    used = _used_addresses(con)
    for h in vpn.hosts():
        if int(h) - int(vpn.network_address) >= 101 and str(h) not in used:
            return str(h)
    return ""


def request_site(con, *, site_id, name, nas_ip, alias, hotspot_profile="hsprof1", wg_iface="wireguard1",
                 admin_peers="", actor="web", tenant_id="", tenant_name="", slug="") -> int:
    """Queue a new site. The server-side `./hubs reconcile` activates it (peer check, secret,
    config validation, container, VPN rule). The web app never gets those privileges."""
    cfg = settings(con)
    site_id, name = (site_id or "").strip().lower(), (name or "").strip()[:80]
    if not name:
        raise HubsError("give the site a display name")
    if con.execute("SELECT 1 FROM sites WHERE id=?", (site_id,)).fetchone():
        raise HubsError(f"site id '{site_id}' already exists")
    validate_site_fields(con, site_id=site_id, nas_ip=nas_ip, alias=alias, cfg=cfg, peers=None)
    for r in con.execute("SELECT site_id, nas_ip, radius_alias FROM site_requests WHERE status='pending'"):
        if site_id == r["site_id"] or {nas_ip, alias} & {r["nas_ip"], r["radius_alias"]}:
            raise HubsError(f"a pending request ('{r['site_id']}') already uses that id or address")
    for v in (hotspot_profile, wg_iface):
        if not PROFILE_RE.match(v or ""):
            raise HubsError(f"invalid RouterOS name {v!r}")
    peers = [p.strip() for p in (admin_peers or "").split(",") if p.strip()]
    for p in peers:
        try:
            ipaddress.ip_address(p)
        except ValueError:
            raise HubsError(f"admin peer {p!r} is not an IP address")
    from . import tenants as _tn
    tenant_id = (tenant_id or "").strip()
    if tenant_id:
        t_row = con.execute("SELECT id FROM tenants WHERE id=?", (tenant_id,)).fetchone()
        if not t_row:
            raise HubsError("choose an existing tenant or leave it blank to create a new one")
        slug, tenant_name = "", ""
    else:
        slug = _tn.validate_slug(con, slug or site_id)
        tenant_name = (tenant_name or name).strip()[:80]
        if con.execute("SELECT 1 FROM tenants WHERE id=?", (slug,)).fetchone():
            raise HubsError(f"a tenant called '{slug}' exists: pick it in the Tenant list, or use another portal address")
        tenant_id = slug
    with tx(con):
        t = now()
        cur = con.execute("""INSERT INTO site_requests(site_id,name,nas_ip,radius_alias,hotspot_profile,wg_iface,
                             admin_peers,status,requested_by,created_at,updated_at,tenant_id,tenant_slug,tenant_name)
                             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                          (site_id, name, nas_ip, alias, hotspot_profile, wg_iface, ",".join(peers), "pending", actor, t, t,
                           tenant_id, slug, tenant_name))
        audit(con, actor, "site.request", site_id, f"nas={nas_ip} alias={alias}")
    return cur.lastrowid


def site_requests(con, statuses=("pending", "failed")) -> list[sqlite3.Row]:
    q = ",".join("?" * len(statuses))
    return list(con.execute(f"SELECT * FROM site_requests WHERE status IN ({q}) ORDER BY id", statuses))


def cancel_site_request(con, req_id: int, actor: str) -> None:
    with tx(con):
        r = con.execute("SELECT site_id FROM site_requests WHERE id=? AND status IN ('pending','failed')", (req_id,)).fetchone()
        if not r:
            raise HubsError("no such pending or failed request")
        con.execute("UPDATE site_requests SET status='cancelled', updated_at=? WHERE id=?", (now(), req_id))
        audit(con, actor, "site.request-cancel", r["site_id"])


# --------------------------------------------------------------------------- admin accounts

def _norm_sites(con, role: str, sites_csv) -> str:
    if role == "platform":
        return ""
    ids = sorted({x.strip() for x in (sites_csv or []) if x.strip()} if isinstance(sites_csv, (list, tuple, set))
                 else {x.strip() for x in (sites_csv or "").split(",") if x.strip()})
    if not ids:
        raise HubsError("a site admin needs at least one site")
    for sid in ids:
        get_site(con, sid)
    return ",".join(ids)


def _platform_left(con, without: str) -> int:
    return con.execute("SELECT COUNT(*) FROM admins WHERE role='platform' AND disabled=0 AND username<>?",
                       (without,)).fetchone()[0]


def _split_role(con, role: str) -> tuple[str, str]:
    """'platform' | 'site' | 'tenant:<id>' -> (stored role, tenant id)."""
    if role.startswith("tenant:"):
        tid = role.split(":", 1)[1]
        if not con.execute("SELECT 1 FROM tenants WHERE id=?", (tid,)).fetchone():
            raise HubsError("no such tenant")
        return "site", tid
    if role not in ("platform", "site"):
        raise HubsError("role must be platform, site or tenant:<id>")
    return role, ""


def admin_create(con, username: str, role: str, sites, actor: str, password: str | None = None) -> str:
    username = (username or "").strip().lower()
    if not ADMIN_RE.match(username):
        raise HubsError("admin username: 3-32 of a-z 0-9 . _ - (use the same name as in Insider Apps for single sign-on)")
    role, tenant = _split_role(con, role)
    pw = password or "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16))
    if len(pw) < 12:
        raise HubsError("admin password must be at least 12 characters")
    with tx(con):
        sites_s = "" if tenant else _norm_sites(con, role, sites)
        if con.execute("SELECT 1 FROM admins WHERE username=?", (username,)).fetchone():
            raise HubsError(f"admin '{username}' already exists")
        con.execute("INSERT INTO admins(username,pw_hash,role,sites,tenant,created_at) VALUES(?,?,?,?,?,?)",
                    (username, hash_admin_password(pw), role, sites_s, tenant, now()))
        audit(con, actor, "admin.add", None, f"admin={username} role={role} tenant={tenant or '-'} sites={sites_s or '*'}")
    return pw


def admin_update(con, username: str, role: str, sites, actor: str) -> None:
    with tx(con):
        r = con.execute("SELECT * FROM admins WHERE username=?", (username,)).fetchone()
        if not r:
            raise HubsError(f"no admin '{username}'")
        role, tenant = _split_role(con, role)
        if r["role"] == "platform" and role != "platform" and not r["disabled"] and _platform_left(con, username) == 0:
            raise HubsError("refused: this is the last active platform admin")
        sites_s = "" if tenant else _norm_sites(con, role, sites)
        con.execute("UPDATE admins SET role=?, sites=?, tenant=? WHERE username=?", (role, sites_s, tenant, username))
        con.execute("DELETE FROM admin_sessions WHERE username=?", (username,))  # re-login picks up new scope
        audit(con, actor, "admin.update", None, f"admin={username} role={role} sites={sites_s or '*'}")


def admin_set_disabled(con, username: str, disabled: bool, actor: str) -> None:
    with tx(con):
        r = con.execute("SELECT * FROM admins WHERE username=?", (username,)).fetchone()
        if not r:
            raise HubsError(f"no admin '{username}'")
        if disabled and r["role"] == "platform" and _platform_left(con, username) == 0:
            raise HubsError("refused: this is the last active platform admin")
        con.execute("UPDATE admins SET disabled=? WHERE username=?", (1 if disabled else 0, username))
        if disabled:
            con.execute("DELETE FROM admin_sessions WHERE username=?", (username,))
        audit(con, actor, "admin.disable" if disabled else "admin.enable", None, f"admin={username}")


def admin_reset_password(con, username: str, actor: str) -> str:
    pw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16))
    with tx(con):
        if con.execute("UPDATE admins SET pw_hash=?, failed=0, locked_until=0 WHERE username=?",
                       (hash_admin_password(pw), username)).rowcount != 1:
            raise HubsError(f"no admin '{username}'")
        con.execute("DELETE FROM admin_sessions WHERE username=?", (username,))
        audit(con, actor, "admin.passwd", None, f"admin={username}")
    return pw
