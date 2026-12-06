"""Platform-admin pages: Settings (sessions), later Tenants and Notifications."""
from __future__ import annotations

import html
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hubsctl import core, identity, notify  # noqa: E402
from hubsctl.core import HubsError  # noqa: E402


def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


class PlatformMixin:
    ended = None

    # ------------------------------------------------------------------ settings
    def settings_page(self, sess, flash=""):
        con = self.db()
        cfg = core.settings(con)
        n = con.execute("SELECT COUNT(*) FROM admin_sessions WHERE expires_at>?", (core.now(),)).fetchone()[0]
        con.close()
        def row(role, label):
            idle, maxh = cfg[f"admin_idle_minutes_{role}"], cfg[f"admin_max_hours_{role}"]
            return (f'<tr><td>{label}</td><td><input name="idle_{role}" value="{e(idle)}" size="5" inputmode="numeric"> minutes</td>'
                    f'<td><input name="max_{role}" value="{e(maxh)}" size="5" inputmode="numeric"> hours</td></tr>')
        body = f"""{flash}<h1>Settings</h1><div class="card mb"><h2>Admin sessions</h2>
<p class="muted">An admin is signed out after the idle time without activity, and always after the maximum time.
Changes apply to everyone at their next click. Idle 5-1440 minutes, maximum 1-72 hours.
Platform admins who arrive through Insider Apps see a "Continue" button after a timeout instead of being signed straight back in.</p>
<form method="post" action="/settings/save"><input type="hidden" name="csrf" value="{e(sess['csrf'])}">
<table><tr><th>Who</th><th>Idle timeout</th><th>Maximum session</th></tr>
{row('platform', 'Platform admins')}{row('tenant', 'Tenant and site admins')}</table><button>Save</button></form></div>
<div class="card"><h2>Sign out everyone</h2><p class="muted">{n} session(s) open now (including yours). Ends all other admin sessions immediately.</p>
<form method="post" action="/settings/signout-all"><input type="hidden" name="csrf" value="{e(sess['csrf'])}"><button class="alt">Sign out all other admins</button></form></div>"""
        self.page("Settings", body, sess)

    def settings_action(self, sess, parts, f):
        con = self.db()
        actor = f"web:{sess['user']}"
        try:
            if parts == ["settings", "save"]:
                vals = {}
                for role in ("platform", "tenant"):
                    for k, key, lo, hi in (("idle", f"admin_idle_minutes_{role}", 5, 1440), ("max", f"admin_max_hours_{role}", 1, 72)):
                        raw = (f.get(f"{k}_{role}") or "").strip()
                        if not raw.isdigit() or not lo <= int(raw) <= hi:
                            return self.settings_page(sess, f'<div class="flash">{k} for {role}: enter a whole number from {lo} to {hi}.</div>')
                        vals[key] = str(int(raw))
                with core.tx(con):
                    for k, v in vals.items():
                        con.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
                    core.audit(con, actor, "settings.sessions", None, " ".join(f"{k}={v}" for k, v in vals.items()))
                return self.settings_page(sess, '<div class="flash ok">Saved.</div>')
            if parts == ["settings", "signout-all"]:
                with core.tx(con):
                    n = con.execute("DELETE FROM admin_sessions WHERE token_hash!=?", (sess["token_hash"],)).rowcount
                    core.audit(con, actor, "settings.signout-all", None, f"sessions={n}")
                return self.settings_page(sess, f'<div class="flash ok">{n} other session(s) ended.</div>')
        except HubsError as ex:
            return self.settings_page(sess, f'<div class="flash">{e(ex)}</div>')
        finally:
            con.close()
        return self.page("Not found", "<p>Not found.</p>", sess, 404)

    # ------------------------------------------------------------------ notifications (SMTP + SMS)
    def notify_page(self, sess, flash=""):
        v = notify.view()
        sm, sx = v["smtp"], v["sms"]
        sel = lambda cur, val, label: f'<option value="{val}"{" selected" if cur == val else ""}>{label}</option>'
        prov = sx.get("provider", "none")
        provs = sel(prov, "none", "Off") + "".join(sel(prov, k, p["label"]) for k, p in notify.SMS_PRESETS.items())
        sec = sm.get("security", "starttls")
        auth = sx.get("auth", "")
        setflag = lambda d, k: ' <span class="muted">(saved; leave blank to keep)</span>' if d.get(k + "_set") else ""
        body = f"""{flash}<h1>Notifications</h1><p class="muted">Used to send Wi-Fi logins to people, and later alerts and receipts.
Credentials are stored in a private file on the server (not in the database, not in logs, never shown again).</p>
<div class="card mb"><h2>Email (SMTP)</h2><form method="post" action="/notifications/smtp"><input type="hidden" name="csrf" value="{e(sess['csrf'])}">
<p class="row"><input name="host" value="{e(sm.get('host', ''))}" placeholder="smtp.example.com" size="26">
<input name="port" value="{e(sm.get('port', '587'))}" size="5"><select name="security">{sel(sec, 'starttls', 'STARTTLS (587)')}{sel(sec, 'ssl', 'SSL (465)')}{sel(sec, 'none', 'None')}</select></p>
<p class="row"><input name="username" value="{e(sm.get('username', ''))}" placeholder="SMTP username" size="26" autocomplete="off">
<input name="password" type="password" placeholder="SMTP password" size="20" autocomplete="new-password">{setflag(sm, 'password')}</p>
<p class="row"><input name="from_addr" value="{e(sm.get('from_addr', ''))}" placeholder="wifi@yourdomain.com" size="26"><input name="from_name" value="{e(sm.get('from_name', ''))}" placeholder="Sender name" size="20"></p>
<button>Save email settings</button></form>
<form method="post" action="/notifications/test-email" class="row" style="margin-top:8px"><input type="hidden" name="csrf" value="{e(sess['csrf'])}">
<input name="to" type="email" placeholder="send a test to..." required><button class="alt">Send test email</button></form></div>
<div class="card"><h2>SMS</h2><form method="post" action="/notifications/sms"><input type="hidden" name="csrf" value="{e(sess['csrf'])}">
<p class="row"><select name="provider">{provs}</select><input name="sender" value="{e(sx.get('sender', ''))}" placeholder="Sender name or number" size="22"></p>
<p class="row"><select name="auth">{sel(auth, '', 'Auth: provider default')}{sel(auth, 'basic', 'Basic (key:secret)')}{sel(auth, 'bearer', 'Bearer (key)')}{sel(auth, 'none', 'None / in headers or body')}</select>
<input name="api_key" type="password" placeholder="API key" size="24" autocomplete="new-password">{setflag(sx, 'api_key')}
<input name="api_secret" type="password" placeholder="API secret" size="24" autocomplete="new-password">{setflag(sx, 'api_secret')}</p>
<details {'open' if prov == 'custom' else ''}><summary><b>Custom HTTP API</b> (Notify Africa, Airtel Tanzania or any gateway; copy the values from the provider's documentation)</summary>
<p><input name="url" value="{e(sx.get('url', ''))}" placeholder="https://api.provider.com/sms/send" size="52"> <select name="method">{sel(sx.get('method', 'POST'), 'POST', 'POST')}{sel(sx.get('method', 'POST'), 'GET', 'GET')}</select></p>
<p><label>Extra headers (JSON)<br><textarea name="headers" rows="2" cols="60" placeholder='{{"X-Api-Key": "..."}}'>{e(sx.get('headers', ''))}</textarea></label></p>
<p><label>Body template. Placeholders: {{to}} {{to_json}} {{plus_to}} {{message}} {{message_json}} {{sender}} {{sender_json}} {{api_key}} {{api_secret}}<br>
<textarea name="body" rows="4" cols="60" placeholder='{{"to": {{to_json}}, "message": {{message_json}}, "from": {{sender_json}}}}'>{e(sx.get('body', ''))}</textarea></label></p>
<p><label>Success text (optional: the reply must contain this)<br><input name="ok_text" value="{e(sx.get('ok_text', ''))}" size="30"></label></p></details>
<button>Save SMS settings</button></form>
<form method="post" action="/notifications/test-sms" class="row" style="margin-top:8px"><input type="hidden" name="csrf" value="{e(sess['csrf'])}">
<input name="to" placeholder="0712 345 678" required><button class="alt">Send test SMS</button></form>
<p class="muted">The gateway must be https and a public address. Redirects are not followed. Beem Africa is preset: choose it, then enter the API key and secret.
Notify Africa and Airtel Tanzania need the custom template, because their API details are not built in.</p></div>"""
        wa = v["whatsapp"]
        wprov = wa.get("provider", "none")
        wprovs = sel(wprov, "none", "Off") + "".join(sel(wprov, k, p["label"]) for k, p in notify.WA_PRESETS.items())
        body += f"""<div class="card" style="margin-top:16px"><h2>WhatsApp</h2>
<p class="muted">Used for people whose number is <b>not</b> +255 and who gave no email (people with an email get email first).
+255 numbers get SMS. Meta needs an approved template with four variables: {{{{1}}}} place, {{{{2}}}} username, {{{{3}}}} password, {{{{4}}}} link.
Twilio sends free text, which WhatsApp only allows inside a 24 hour conversation window; for first contact use the Custom option with your Twilio content template.</p>
<form method="post" action="/notifications/whatsapp"><input type="hidden" name="csrf" value="{e(sess['csrf'])}">
<p class="row"><select name="provider">{wprovs}</select><input name="phone_id" value="{e(wa.get('phone_id', ''))}" placeholder="Meta phone number ID" size="22">
<input name="sender" value="{e(wa.get('sender', ''))}" placeholder="Twilio From, e.g. +14155238886" size="24"></p>
<p class="row"><input name="template" value="{e(wa.get('template', ''))}" placeholder="Meta template name" size="22"><input name="lang" value="{e(wa.get('lang', 'en'))}" size="5">
<input name="api_key" type="password" placeholder="Meta token / Twilio Account SID" size="26" autocomplete="new-password">{setflag(wa, 'api_key')}
<input name="api_secret" type="password" placeholder="Twilio Auth Token" size="24" autocomplete="new-password">{setflag(wa, 'api_secret')}</p>
<details {'open' if wprov == 'custom' else ''}><summary><b>Custom HTTP API</b></summary>
<p><input name="url" value="{e(wa.get('url', ''))}" placeholder="https://api.provider.com/whatsapp/send" size="52"> <select name="method">{sel(wa.get('method', 'POST'), 'POST', 'POST')}{sel(wa.get('method', 'POST'), 'GET', 'GET')}</select>
<select name="auth">{sel(wa.get('auth', ''), '', 'Auth: provider default')}{sel(wa.get('auth', ''), 'basic', 'Basic')}{sel(wa.get('auth', ''), 'bearer', 'Bearer')}{sel(wa.get('auth', ''), 'none', 'None')}</select></p>
<p><label>Extra headers (JSON)<br><textarea name="headers" rows="2" cols="60">{e(wa.get('headers', ''))}</textarea></label></p>
<p><label>Body template. Placeholders: {{to}} {{to_json}} {{to_url}} {{message}} {{message_json}} {{message_url}} {{display_json}} {{username_json}} {{password_json}} {{link_json}} {{sender_json}} {{template_json}}<br>
<textarea name="body" rows="4" cols="60">{e(wa.get('body', ''))}</textarea></label></p>
<p><label>Success text (optional)<br><input name="ok_text" value="{e(wa.get('ok_text', ''))}" size="30"></label></p></details>
<button>Save WhatsApp settings</button></form>
<form method="post" action="/notifications/test-whatsapp" class="row" style="margin-top:8px"><input type="hidden" name="csrf" value="{e(sess['csrf'])}">
<input name="to" placeholder="+1 415 555 0123" required><button class="alt">Send test WhatsApp</button></form></div>
<div class="card" style="margin-top:16px"><h2>Who gets what</h2><p>+255 phone: SMS (and email if given). Any other country: email first; WhatsApp when there is no email or the email fails.
Never repeated on a channel that already delivered.</p></div>"""
        self.page("Notifications", body, sess)

    def notify_action(self, sess, parts, f):
        actor = f"web:{sess['user']}"
        try:
            if parts == ["notifications", "smtp"]:
                notify.update(smtp={k: f.get(k, "") for k in notify.SMTP_FIELDS})
                msg = "Email settings saved."
            elif parts == ["notifications", "sms"]:
                notify.update(sms={k: f.get(k, "") for k in notify.SMS_FIELDS})
                msg = "SMS settings saved."
            elif parts == ["notifications", "whatsapp"]:
                notify.update(whatsapp={k: f.get(k, "") for k in notify.WA_FIELDS})
                msg = "WhatsApp settings saved."
            elif parts == ["notifications", "test-whatsapp"]:
                notify.send_whatsapp(identity.normalize_phone(f.get("to", "")), "Insider Hubs test message.",
                                     {"display": "Insider Hubs", "username": "test", "password": "test", "link": "https://hubs.insider.co.tz"})
                msg = "Test WhatsApp accepted by the gateway."
            elif parts == ["notifications", "test-email"]:
                notify.send_email(identity.normalize_email(f.get("to", "")), "Insider Hubs test", "This is a test message from Insider Hubs.")
                msg = "Test email sent."
            elif parts == ["notifications", "test-sms"]:
                notify.send_sms(identity.normalize_phone(f.get("to", "")), "Insider Hubs test message.")
                msg = "Test SMS accepted by the gateway."
            else:
                return self.page("Not found", "<p>Not found.</p>", sess, 404)
        except HubsError as ex:
            return self.notify_page(sess, f'<div class="flash">{e(ex)}</div>')
        con = self.db()
        with core.tx(con):
            core.audit(con, actor, "notifications." + parts[1], None, "")
        con.close()
        return self.notify_page(sess, f'<div class="flash ok">{e(msg)}</div>')
