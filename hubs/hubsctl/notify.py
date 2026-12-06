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
WA_PRESETS = {
    "meta": {
        "label": "WhatsApp Cloud API (Meta)",
        "url": "https://graph.facebook.com/v20.0/{phone_id}/messages", "method": "POST", "auth": "bearer",
        "headers": {"Content-Type": "application/json"},
        # Business-initiated messages must use an approved template with 4 body variables: {{1}} place, {{2}} username, {{3}} password, {{4}} link
        "body": '{"messaging_product": "whatsapp", "to": {to_json}, "type": "template", "template": {"name": {template_json}, '
                '"language": {"code": {lang_json}}, "components": [{"type": "body", "parameters": ['
                '{"type": "text", "text": {display_json}}, {"type": "text", "text": {username_json}}, '
                '{"type": "text", "text": {password_json}}, {"type": "text", "text": {link_json}}]}]}}',
    },
    "twilio": {
        "label": "WhatsApp via Twilio",
        "url": "https://api.twilio.com/2010-04-01/Accounts/{api_key}/Messages.json", "method": "POST", "auth": "basic",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "body": "To=whatsapp%3A%2B{to_url}&From=whatsapp%3A{sender_url}&Body={message_url}",
    },
    "custom": {"label": "Custom HTTP API", "url": "", "method": "POST", "auth": "none",
               "headers": {"Content-Type": "application/json"}, "body": ""},
}
WA_FIELDS = ("provider", "url", "method", "auth", "api_key", "api_secret", "sender", "phone_id", "template", "lang",
             "headers", "body", "ok_text")
SMS_FIELDS = ("provider", "url", "method", "auth", "api_key", "api_secret", "sender", "headers", "body", "ok_text")
SMTP_FIELDS = ("host", "port", "security", "username", "password", "from_addr", "from_name")
SECRET_KEYS = {"api_key", "api_secret", "password"}
HOME_PREFIX = "255"   # Tanzania: these numbers get SMS; every other country gets email, else WhatsApp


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
            "sms": cfg.get("sms", {}).get("provider", "none") not in ("", "none"),
            "whatsapp": cfg.get("whatsapp", {}).get("provider", "none") not in ("", "none")}


def update(smtp: dict | None = None, sms: dict | None = None, whatsapp: dict | None = None) -> None:
    """Merge form values. A blank secret keeps the stored one."""
    cfg = load()
    for key, new, fields in (("smtp", smtp, SMTP_FIELDS), ("sms", sms, SMS_FIELDS), ("whatsapp", whatsapp, WA_FIELDS)):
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
    for key, presets, label in (("sms", SMS_PRESETS, "SMS"), ("whatsapp", WA_PRESETS, "WhatsApp")):
        m = cfg.get(key, {})
        if m.get("provider") not in (None, "none", "", *presets):
            raise HubsError(f"unknown {label} provider")
        if m.get("headers"):
            try:
                h = json.loads(m["headers"])
                assert isinstance(h, dict)
            except (ValueError, AssertionError):
                raise HubsError(f'{label} headers must be a JSON object, e.g. {{"Authorization": "Bearer ..."}}') from None
        if m.get("provider") == "custom" and (m.get("url") or "") and not m["url"].lower().startswith("https://"):
            raise HubsError(f"{label} API URL must start with https://")
    save(cfg)


def view() -> dict:
    """Settings for display: secrets replaced by a flag."""
    cfg = load()
    out = {"smtp": {}, "sms": {}, "whatsapp": {}}
    for key in ("smtp", "sms", "whatsapp"):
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
        v = str(v)
        out = (out.replace("{" + k + "_json}", json.dumps(v)).replace("{" + k + "_url}", urllib.parse.quote_plus(v))
               .replace("{" + k + "}", v))
    return out


def _http_send(m: dict, presets: dict, vals: dict, label: str) -> None:
    prov = m.get("provider", "none")
    if prov in ("none", "", None):
        raise HubsError(f"{label} is not set up (platform admin: Notifications)")
    preset = presets.get(prov, presets["custom"])
    vals = {**vals, "sender": m.get("sender", ""), "api_key": m.get("api_key", ""), "api_secret": m.get("api_secret", ""),
            "phone_id": m.get("phone_id", ""), "template": m.get("template", ""), "lang": m.get("lang") or "en"}
    url = _render(m.get("url") or preset["url"], {k: urllib.parse.quote(str(v), safe="") for k, v in vals.items()})
    if not url.lower().startswith("https://"):
        raise HubsError(f"{label} API URL must start with https://")
    _public_host(urllib.parse.urlparse(url).hostname or "")
    headers = dict(preset["headers"])
    if m.get("headers"):
        headers.update(json.loads(m["headers"]))
    auth = m.get("auth") or preset["auth"]
    if auth == "basic":
        headers["Authorization"] = "Basic " + base64.b64encode(f"{vals['api_key']}:{vals['api_secret']}".encode()).decode()
    elif auth == "bearer":
        headers["Authorization"] = "Bearer " + vals["api_key"]
    body = _render(m.get("body") or preset["body"], vals)
    method = (m.get("method") or preset["method"]).upper()
    if method == "GET":
        url += ("&" if "?" in url else "?") + body.lstrip("?")
        data = None
    else:
        data = body.encode()
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=12) as r:  # https only, public host only, no redirects
            text = r.read(4096).decode("utf-8", "replace")
            ok = 200 <= r.status < 300
    except urllib.error.HTTPError as ex:
        raise HubsError(f"{label} gateway answered HTTP {ex.code}") from None
    except (OSError, ValueError) as ex:
        raise HubsError(f"{label} failed: {type(ex).__name__}") from None
    need = (m.get("ok_text") or "").strip()
    if not ok or (need and need not in text):
        raise HubsError(f"{label} gateway did not confirm the message")


def send_sms(to_digits: str, message: str) -> None:
    _http_send(load().get("sms", {}), SMS_PRESETS, {"to": to_digits, "plus_to": "+" + to_digits, "message": message}, "SMS")


def send_whatsapp(to_digits: str, message: str, fields: dict | None = None) -> None:
    vals = {"to": to_digits, "plus_to": "+" + to_digits, "message": message, "display": "", "username": "", "password": "", "link": ""}
    vals.update(fields or {})
    _http_send(load().get("whatsapp", {}), WA_PRESETS, vals, "WhatsApp")


# --------------------------------------------------------------------------- credentials

def credentials_text(display: str, username: str, password: str, portal_url: str) -> str:
    return (f"{display} Wi-Fi login. Username: {username}  Password: {password}. "
            f"Sign in on the Wi-Fi page. Change your password at {portal_url}")


def channels_for(person: dict, cfg: dict | None = None) -> list[str]:
    """Which channels to try, in order. +255 numbers: SMS (and email if given). Any other country: email first,
    then WhatsApp; the local SMS gateway is never used for foreign numbers."""
    cfg = cfg or configured()
    phone, email = person.get("phone") or "", person.get("email") or ""
    out = []
    if phone.startswith(HOME_PREFIX):
        if cfg["sms"]:
            out.append("sms")
        if email and cfg["email"]:
            out.append("email")
    else:
        if email and cfg["email"]:
            out.append("email")
        if phone and cfg["whatsapp"]:
            out.append("whatsapp")
        elif not phone and email and cfg["email"]:
            pass
    return out


def send_credentials(person: dict, display: str, username: str, password: str, portal_url: str) -> list[str]:
    """Send the login. Home numbers: SMS (+ email). Foreign numbers: email, falling back to WhatsApp when there is no
    email or the email fails. Returns what was sent; raises only if nothing worked and something was tried.
    Never logs the message."""
    text, sent, errs = credentials_text(display, username, password, portal_url), [], []
    chans = channels_for(person)
    foreign = bool(person.get("phone")) and not person["phone"].startswith(HOME_PREFIX)
    for ch in chans:
        if foreign and ch == "whatsapp" and sent:
            break  # email already delivered: no need for WhatsApp
        try:
            if ch == "sms":
                send_sms(person["phone"], text)
            elif ch == "email":
                send_email(person["email"], f"Your {display} Wi-Fi login", text)
            else:
                send_whatsapp(person["phone"], text, {"display": display, "username": username, "password": password, "link": portal_url})
            sent.append(ch)
        except HubsError as ex:
            errs.append(f"{ch}: {ex}")
    if not sent and errs:
        raise HubsError("; ".join(errs))
    return sent
