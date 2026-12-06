"""Routing and rendering checks for notify.py (no network)."""
import json, os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["HUBS_VAR"] = tempfile.mkdtemp()
from hubsctl import core, identity, notify  # noqa: E402
os.makedirs(core.VAR / "control", exist_ok=True)
bad = 0
def check(name, cond):
    global bad
    print(("PASS  " if cond else "FAIL  ") + name); bad += (not cond)
all_on = {"sms": True, "email": True, "whatsapp": True}
check("+255 number: SMS", notify.channels_for({"phone": "255712345678"}, all_on) == ["sms"])
check("+255 number with email: SMS and email", notify.channels_for({"phone": "255712345678", "email": "a@b.co"}, all_on) == ["sms", "email"])
check("+1 number with email: email first, then WhatsApp", notify.channels_for({"phone": "14155550123", "email": "a@b.co"}, all_on) == ["email", "whatsapp"])
check("+44 number without email: WhatsApp only, never SMS", notify.channels_for({"phone": "447700900123"}, all_on) == ["whatsapp"])
check("foreign number, WhatsApp not set up, no email: nothing", notify.channels_for({"phone": "14155550123"}, {"sms": True, "email": False, "whatsapp": False}) == [])
check("email only person: email", notify.channels_for({"email": "a@b.co"}, all_on) == ["email"])
check("phone normalisation keeps +1 and +44", identity.normalize_phone("+1 (415) 555-0123") == "14155550123" and identity.normalize_phone("+44 7700 900123") == "447700900123")
check("0754776015 defaults to +255754776015", identity.normalize_phone("0754776015") == "255754776015" and "0754776015" in identity.phone_forms("255754776015"))
check("local 0 prefix is Tanzanian", identity.normalize_phone("0712 345 678") == "255712345678")
check("foreign numbers get +digits and digits aliases", identity.phone_forms("14155550123") == ["14155550123", "+14155550123"])
b = notify.WA_PRESETS["meta"]["body"]
r = notify._render(b, {"to": "14155550123", "template": "wifi_login", "lang": "en", "display": 'Cafe "X"', "username": "u", "password": "p w", "link": "https://x"})
d = json.loads(r)
check("Meta body is valid JSON with escaped values", d["to"] == "14155550123" and d["template"]["components"][0]["parameters"][0]["text"] == 'Cafe "X"')
t = notify._render(notify.WA_PRESETS["twilio"]["body"], {"to": "14155550123", "sender": "+14155238886", "message": "Hi & bye"})
check("Twilio body is form-encoded", t == "To=whatsapp%3A%2B14155550123&From=whatsapp%3A%2B14155238886&Body=Hi+%26+bye")
sys.exit(1 if bad else 0)
