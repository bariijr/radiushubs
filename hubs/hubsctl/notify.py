"""Outgoing email (SMTP) and SMS for credentials and messages to Wi-Fi users.

Provider settings live in var/control/notify.json (mode 0600), never in the database or logs.
SMS providers are data, not code: a preset (Beem Africa) or a custom HTTP template you fill in from
the provider's documentation (Notify Africa, Airtel Tanzania, any gateway). Messages are never logged.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import smtplib
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

from . import core
from .core import HubsError

SMS_PRESETS = {
    "beem": {
        "label": "Beem Africa",
        "url": "https://apisms.beem.africa/v1/send", "method": "POST", "auth": "basic",
        "headers": {"Content-Type": "application/json"},
        "body": '{"source_addr": {sender_json}, "schedule_time": "", "encoding": "0", "message": {message_json}, '
                '"recipients": [{"recipient_id": "1", "dest_addr": {to_json}}]}',
    },
    "custom": {"label": "Custom HTTP API (Notify Africa, Airtel Tanzania, other)", "url": "", "method": "POST", "auth": "none",
               "headers": {"Content-Type": "application/json"}, "body": ""},
}
SMS_FIELDS = ("provider", "url", "method", "auth", "api_key", "api_secret", "sender", "headers", "body", "ok_text")
SMTP_FIELDS = ("host", "port", "security", "username", "password", "from_addr", "from_name")
SECRET_KEYS = {"api_key", "api_secret", "password"}


def _path():
    return core.VAR / "control" / "notify.json"


def load() -> dict:
    try:
        return json.loads(_path().read_text())
    except (OSError, ValueError):
        return {"smtp": {}, "sms": {"provider": "none"}}


def save(cfg: dict) -> None:
    core.write_private(_path(), json.dumps(cfg, indent=1) + "\n")


def configured() -> dict:
    cfg = load()
    return {"email": bool(cfg.get("smtp", {}).get("host") and cfg["smtp"].get("from_addr")),
            "sms": cfg.get("sms", {}).get("provider", "none") not in ("", "none")}


def update(smtp: dict | None = None, sms: dict | None = None) -> None:
    """Merge form values. A blank secret keeps the stored one."""
    cfg = load()
    for key, new, fields in (("smtp", smtp, SMTP_FIELDS), ("sms", sms, SMS_FIELDS)):
        if new is None:
            continue
        cur = cfg.setdefault(key, {})
        for k in fields:
            v = (new.get(k) or "").strip() if k not in ("body",) else (new.get(k) or "").strip()
            if k in SECRET_KEYS and not v:
                continue
            cur[k] = v
    s = cfg.get("smtp", {})
    if s.get("port") and not str(s["port"]).isdigit():
        raise HubsError("SMTP port must be a number")
    if s.get("security") not in (None, "", "starttls", "ssl", "none"):
        raise HubsError("SMTP security must be starttls, ssl or none")
    m = cfg.get("sms", {})
    if m.get("provider") not in (None, "none", "", *SMS_PRESETS):
        raise HubsError("unknown SMS provider")
    if m.get("headers"):
        try:
            h = json.loads(m["headers"])
            assert isinstance(h, dict)
        except (ValueError, AssertionError):
            raise HubsError('SMS headers must be a JSON object, e.g. {"Authorization": "Bearer ..."}') from None
    if m.get("provider") == "custom" and (m.get("url") or "") and not m["url"].lower().startswith("https://"):
        raise HubsError("SMS API URL must start with https://")
    save(cfg)


def view() -> dict:
    """Settings for display: secrets replaced by a flag."""
    cfg = load()
    out = {"smtp": {}, "sms": {}}
    for key in ("smtp", "sms"):
        for k, v in cfg.get(key, {}).items():
            out[key][k] = "" if k in SECRET_KEYS else v
            if k in SECRET_KEYS:
                out[key][k + "_set"] = bool(v)
    return out


# --------------------------------------------------------------------------- email

def send_email(to: str, subject: str, body: str) -> None:
    s = load().get("smtp", {})
    if not (s.get("host") and s.get("from_addr")):
        raise HubsError("email is not set up (platform admin: Notifications)")
    msg = EmailMessage()
    msg["From"] = f"{s.get('from_name') or 'Insider Hubs'} <{s['from_addr']}>"
    msg["To"], msg["Subject"] = to, subject
    msg.set_content(body)
    port, sec = int(s.get("port") or 587), s.get("security") or "starttls"
    try:
        ctx = ssl.create_default_context()
        if sec == "ssl":
            srv = smtplib.SMTP_SSL(s["host"], port, timeout=10, context=ctx)
        else:
            srv = smtplib.SMTP(s["host"], port, timeout=10)
            if sec == "starttls":
                srv.starttls(context=ctx)
        with srv:
            if s.get("username"):
                srv.login(s["username"], s.get("password", ""))
            srv.send_message(msg)
    except (OSError, smtplib.SMTPException) as ex:
        raise HubsError(f"email failed: {type(ex).__name__}") from None


# --------------------------------------------------------------------------- SMS

def _public_host(host: str) -> None:
    """SSRF guard: the SMS gateway must resolve to public addresses only."""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        raise HubsError("SMS gateway host does not resolve") from None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise HubsError("SMS gateway must be a public address")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # a redirect could lead to an internal address
        return None


def _render(tpl: str, vals: dict) -> str:
    out = tpl
    for k, v in vals.items():
        out = out.replace("{" + k + "_json}", json.dumps(v)).replace("{" + k + "}", v)
    return out


def send_sms(to_digits: str, message: str) -> None:
    m = load().get("sms", {})
    prov = m.get("provider", "none")
    if prov in ("none", "", None):
        raise HubsError("SMS is not set up (platform admin: Notifications)")
    preset = SMS_PRESETS.get(prov, SMS_PRESETS["custom"])
    url = m.get("url") or preset["url"]
    if not url.lower().startswith("https://"):
        raise HubsError("SMS API URL must start with https://")
    _public_host(urllib.parse.urlparse(url).hostname or "")
    headers = dict(preset["headers"])
    if m.get("headers"):
        headers.update(json.loads(m["headers"]))
    auth = m.get("auth") or preset["auth"]
    if auth == "basic":
        headers["Authorization"] = "Basic " + base64.b64encode(f"{m.get('api_key', '')}:{m.get('api_secret', '')}".encode()).decode()
    elif auth == "bearer":
        headers["Authorization"] = "Bearer " + m.get("api_key", "")
    vals = {"to": to_digits, "plus_to": "+" + to_digits, "message": message, "sender": m.get("sender", ""),
            "api_key": m.get("api_key", ""), "api_secret": m.get("api_secret", "")}
    body = _render(m.get("body") or preset["body"], vals)
    method = (m.get("method") or preset["method"]).upper()
    if method == "GET":
        url += ("&" if "?" in url else "?") + body.lstrip("?")
        data = None
    else:
        data = body.encode()
    req = urllib.request.Request(_render(url, {k: urllib.parse.quote(v) for k, v in vals.items()}), data=data, headers=headers, method=method)
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=12) as r:  # https only, public host only, no redirects
            text = r.read(4096).decode("utf-8", "replace")
            ok = 200 <= r.status < 300
    except urllib.error.HTTPError as ex:
        raise HubsError(f"SMS gateway answered HTTP {ex.code}") from None
    except (OSError, ValueError) as ex:
        raise HubsError(f"SMS failed: {type(ex).__name__}") from None
    need = (m.get("ok_text") or "").strip()
    if not ok or (need and need not in text):
        raise HubsError("SMS gateway did not confirm the message")


# --------------------------------------------------------------------------- credentials

def credentials_text(display: str, username: str, password: str, portal_url: str) -> str:
    return (f"{display} Wi-Fi login. Username: {username}  Password: {password}. "
            f"Sign in on the Wi-Fi page. Change your password at {portal_url}")


def send_credentials(person: dict, display: str, username: str, password: str, portal_url: str) -> list[str]:
    """Try every contact the person has. Returns what was sent ('sms', 'email'); raises only if nothing worked
    and something was configured. Never logs the message."""
    cfg, text, sent, errs = configured(), credentials_text(display, username, password, portal_url), [], []
    if person.get("phone") and cfg["sms"]:
        try:
            send_sms(person["phone"], text)
            sent.append("sms")
        except HubsError as ex:
            errs.append(str(ex))
    if person.get("email") and cfg["email"]:
        try:
            send_email(person["email"], f"Your {display} Wi-Fi login", text)
            sent.append("email")
        except HubsError as ex:
            errs.append(str(ex))
    if not sent and errs:
        raise HubsError("; ".join(errs))
    return sent
