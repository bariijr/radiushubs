"""People behind Wi-Fi accounts: names, phone, email, the login aliases that go with them,
and default usernames (first letter of the first name + surname).

A person can sign in with username, phone or email. RADIUS resolves phone/email to the account's
username through the site table hubs_aliases (see radius/templates/sites-enabled/hubs).
"""
from __future__ import annotations

import re
import unicodedata

from .core import HubsError, MAC_RE, USERNAME_RE, now

PHONE_RE = re.compile(r"^\+?[0-9][0-9 ()-]{7,18}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
NAME_PART_RE = re.compile(r"^[^\x00-\x1f<>0-9@]{1,40}$")
LOOKS_PHONE = re.compile(r"^\+?[0-9]{7,15}$")


def normalize_phone(raw: str) -> str:
    """'+255 712 345 678', '0712345678', '255712345678' -> '255712345678' (Tanzania default for 0xxxxxxxxx)."""
    raw = (raw or "").strip()
    if not PHONE_RE.match(raw):
        raise HubsError("enter a valid phone number, e.g. 0712 345 678")
    d = re.sub(r"\D", "", raw)
    if d.startswith("0") and len(d) == 10:
        d = "255" + d[1:]
    if not 9 <= len(d) <= 15:
        raise HubsError("enter a valid phone number, e.g. 0712 345 678")
    return d


def normalize_email(raw: str) -> str:
    raw = (raw or "").strip().lower()
    if not EMAIL_RE.match(raw) or len(raw) > 120:
        raise HubsError("enter a valid email address")
    return raw


def clean_name(raw: str, label: str, required: bool = False) -> str:
    raw = re.sub(r"\s+", " ", (raw or "").strip())
    if not raw:
        if required:
            raise HubsError(f"{label} is required")
        return ""
    if not NAME_PART_RE.match(raw):
        raise HubsError(f"{label}: use letters only (max 40)")
    return raw


def phone_forms(d: str) -> list[str]:
    """Every way a person may type their number at the login page."""
    forms = [d, "+" + d]
    if d.startswith("255") and len(d) == 12:
        forms.append("0" + d[3:])
    return forms


def display_name(first: str, middle: str, last: str) -> str:
    return " ".join(x for x in (first, middle, last) if x)


def suggest_username(first: str, last: str, taken=lambda u: False) -> str:
    """First letter of the first name + surname, ASCII lowercase ('Baraka Minja' -> 'bminja'); add a number if taken."""
    def ascii_(s):
        return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower())
    base = (ascii_(first)[:1] + ascii_(last))[:24] or "user"
    cand, n = base, 1
    while taken(cand) and n < 1000:
        n += 1
        cand = f"{base}{n}"
    return cand


def username_ok_for_people(u: str) -> str:
    """A username must not look like a phone number or an email: those are login aliases."""
    if not USERNAME_RE.match(u or ""):
        raise HubsError("username: use 1-64 of A-Z a-z 0-9 . _ - (no spaces)")
    if MAC_RE.match(u):
        return u
    if "@" in u or LOOKS_PHONE.match(u):
        raise HubsError("username cannot look like a phone number or an email (those are separate ways to sign in)")
    return u


def set_identity(con, username: str, first="", middle="", last="", phone="", email="") -> dict:
    """Validate + store names/contacts for an existing hubs_users row and rebuild its login aliases.
    Raises when the phone/email already belongs to another account at this site."""
    first, middle, last = clean_name(first, "First name"), clean_name(middle, "Middle name"), clean_name(last, "Last name")
    phone = normalize_phone(phone) if (phone or "").strip() else ""
    email = normalize_email(email) if (email or "").strip() else ""
    want = [(f, "phone") for f in phone_forms(phone)] if phone else []
    if email:
        want.append((email, "email"))
    for ident, kind in want:
        own = con.execute("SELECT username FROM hubs_aliases WHERE identifier=?", (ident,)).fetchone()
        if own and own[0] != username:
            raise HubsError(f"this {kind} already belongs to another account at this site")
        clash = con.execute("SELECT 1 FROM hubs_users WHERE username=? AND username!=?", (ident, username)).fetchone()
        if clash:
            raise HubsError(f"this {kind} is already used as a username")
    con.execute("DELETE FROM hubs_aliases WHERE username=?", (username,))
    for ident, kind in want:
        con.execute("INSERT INTO hubs_aliases(identifier,username,kind) VALUES(?,?,?)", (ident, username, kind))
    con.execute("""UPDATE hubs_users SET first_name=?, middle_name=?, last_name=?, phone=?, email=?, updated_at=? WHERE username=?""",
                (first, middle, last, phone, email, now(), username))
    return {"first_name": first, "middle_name": middle, "last_name": last, "phone": phone, "email": email}


def resolve_login(con, identifier: str) -> str | None:
    """Username for a typed username / phone / email at this site, or None. Used by the web pages;
    RADIUS does the same lookup in SQL."""
    ident = (identifier or "").strip()
    if not ident:
        return None
    key = ident.lower() if "@" in ident else re.sub(r"[ -]", "", ident)
    r = con.execute("SELECT username FROM hubs_aliases WHERE identifier=?", (key,)).fetchone()
    if r:
        return r[0]
    r = con.execute("SELECT username FROM hubs_users WHERE username=?", (ident,)).fetchone()
    return r[0] if r else None
