"""Tenants: the customer that owns one or more sites, with its own public portal at
https://hubs.insider.co.tz/<slug>/ (display name, logo, contact phone and email).

Tenant lookup is by Host first (custom domains, table tenant_domains) and path second, so white-label
addresses can be added later without touching the pages.
"""
from __future__ import annotations

import base64
import re

from .core import HubsError, now

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
RESERVED = {"p", "site", "sites", "login", "logout", "admin", "admins", "api", "audit", "settings", "tenants", "static",
            "assets", "healthz", "app", "new", "platform", "notify", "register", "password", "hotspot", "r", "favicon",
            "robots", "www", "mail", "ftp", "ns1", "ns2", "hubs", "insider", "radius", "wifi", "t", "u"}
PHONE_OK = re.compile(r"^\+?[0-9][0-9 ()-]{5,20}$")


def validate_slug(con, slug: str, tenant_id: str | None = None) -> str:
    slug = (slug or "").strip().lower()
    if not SLUG_RE.match(slug):
        raise HubsError("portal address: 2-32 lowercase letters, digits and dashes, starting with a letter or digit")
    if slug in RESERVED:
        raise HubsError(f"'{slug}' is reserved; choose another portal address")
    r = con.execute("SELECT id FROM tenants WHERE slug=?", (slug,)).fetchone()
    if r and r["id"] != tenant_id:
        raise HubsError(f"portal address /{slug} is already used")
    if con.execute("SELECT 1 FROM site_requests WHERE tenant_slug=? AND status='pending' AND tenant_id!=?", (slug, tenant_id or "")).fetchone():
        raise HubsError(f"portal address /{slug} is already requested")
    return slug


def all_tenants(con) -> list[dict]:
    rows = con.execute("""SELECT t.*, (SELECT COUNT(*) FROM sites s WHERE s.tenant_id=t.id) AS site_count
                          FROM tenants t ORDER BY t.name""").fetchall()
    return [dict(r) for r in rows]


def by_slug(con, slug: str) -> dict | None:
    r = con.execute("SELECT * FROM tenants WHERE slug=?", ((slug or "").lower(),)).fetchone()
    return dict(r) if r else None


def by_host(con, host: str) -> dict | None:
    host = (host or "").split(":")[0].lower()
    r = con.execute("""SELECT t.* FROM tenant_domains d JOIN tenants t ON t.id=d.tenant_id WHERE d.domain=?""", (host,)).fetchone()
    return dict(r) if r else None


def tenant_sites(con, tenant_id: str) -> list[dict]:
    return [dict(r) for r in con.execute("SELECT id, name FROM sites WHERE tenant_id=? ORDER BY name", (tenant_id,))]


def display(t: dict) -> str:
    return t.get("display_name") or t.get("name") or t.get("id") or ""


def logo_of(t: dict) -> tuple[str, bytes] | None:
    if not t.get("logo_b64"):
        return None
    ext = {"image/png": "png", "image/jpeg": "jpg", "image/svg+xml": "svg"}.get(t["logo_mime"], "png")
    return f"logo.{ext}", base64.b64decode(t["logo_b64"])


def ensure_tenant(con, tenant_id: str, name: str, slug: str | None = None) -> None:
    """Called inside site creation (caller holds a transaction)."""
    con.execute("INSERT OR IGNORE INTO tenants(id,name,created_at) VALUES(?,?,?)", (tenant_id, name, now()))
    if slug:
        con.execute("UPDATE tenants SET slug=? WHERE id=? AND slug=''", (slug, tenant_id))
    con.execute("UPDATE tenants SET slug=id WHERE id=? AND slug=''", (tenant_id,))


def update(con, tenant_id: str, *, display_name: str, slug: str, phone: str, email: str,
           logo: bytes | None = None, remove_logo: bool = False, actor: str = "cli") -> None:
    from . import hotspot, identity
    from .core import audit, tx
    t = con.execute("SELECT * FROM tenants WHERE id=?", (tenant_id,)).fetchone()
    if not t:
        raise HubsError("no such tenant")
    slug = validate_slug(con, slug or t["slug"], tenant_id)
    display_name = re.sub(r"[\x00-\x1f<>]", "", display_name or "").strip()[:80]
    phone = (phone or "").strip()
    if phone and not PHONE_OK.match(phone):
        raise HubsError("contact phone: digits, spaces, + ( ) - only")
    email = identity.normalize_email(email) if (email or "").strip() else ""
    upd = {"display_name": display_name, "slug": slug, "contact_phone": phone, "contact_email": email, "updated_at": now()}
    if remove_logo:
        upd.update(logo_mime="", logo_b64="")
    elif logo:
        upd.update(logo_mime=hotspot.sniff_logo(logo), logo_b64=base64.b64encode(logo).decode())
    with tx(con):
        con.execute(f"UPDATE tenants SET {', '.join(k + '=?' for k in upd)} WHERE id=?", (*upd.values(), tenant_id))
        audit(con, actor, "tenant.update", None, f"tenant={tenant_id} slug={slug}" + (" logo" if logo else ""))
