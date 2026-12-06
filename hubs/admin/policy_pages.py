"""Policy tab: block lists, VPN blocking, WireGuard tunnel upload, generated router commands."""
from __future__ import annotations

import html
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from hubsctl import core, policy  # noqa: E402


def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


class PolicyMixin:
    def policy_page(self, sess, site, flash="", show_script=False):
        sid, csrf = e(site["id"]), e(sess["csrf"])
        pol = policy.load(site["id"])
        tv = policy.tunnel_view(pol["tunnel"])
        cats = "".join(f'<label><input type="checkbox" name="cat" value="{e(c)}"{" checked" if c in pol["block_categories"] else ""}> {e(c)}</label> '
                       for c in policy.BLOCK_CATEGORIES)
        tun = (f'<p><b>Tunnel:</b> {e(tv["endpoint"])} · address {e(tv["address"])} · server key {e(tv["public_key"][:10])}… '
               f'{"· preshared key set " if tv["has_psk"] else ""}<span class="muted">(your private key is stored and never shown again)</span></p>'
               f'<form method="post" action="/site/{sid}/policy/tunnel-clear" onsubmit="return confirm(\'Remove the tunnel and its site list?\')">'
               f'<input type="hidden" name="csrf" value="{csrf}"><button class="alt">Remove tunnel</button></form>') if tv else \
            '<p class="muted">No tunnel yet. Upload the .conf file from your WireGuard provider or server (a standard wg-quick file).</p>'
        script = (f'<div class="card mb"><h2>Router commands</h2><p class="muted">Paste in Safe Mode on the router. Contains the tunnel private key. '
                  f'Run again after every change; it replaces the old policy.</p><textarea readonly rows="16" class="code">'
                  f'{e(policy.router_script(site, pol))}</textarea></div>') if show_script else \
            f'<p><a class="btn" href="/site/{sid}/policy?script=1">Show router commands</a></p>'
        body = f"""{flash}<h1>{e(site['name'])}</h1>{self.tabs(site, "policy")}
<div class="card mb"><h2>Blocking</h2>
<p class="muted">Blocked names stop resolving for everyone on this Wi-Fi, including their subdomains. Needs the DNS commands from the Browsing tab.
HTTPS hides page addresses, so this blocks whole websites, not single pages. A VPN that looks like normal web traffic cannot be detected.</p>
<form method="post" action="/site/{sid}/policy/save"><input type="hidden" name="csrf" value="{csrf}">
<p>{cats}</p>
<p><label><input type="checkbox" name="block_vpn" value="1"{" checked" if pol["block_vpn"] else ""}> Block common VPNs (VPN provider names, OpenVPN, PPTP, L2TP, IPsec, GRE, WireGuard default port)</label></p>
<p><label>Also block these websites (one per line)<br><textarea name="block_domains" rows="4" cols="50">{e(chr(10).join(pol['block_domains']))}</textarea></label></p>
<p><label>Block ports (for example tcp/25 or udp/6881-6889)<br><input name="ports" size="50" value="{e(' '.join(pol['block_ports']))}"></label></p>
<p><label>Send these websites through the tunnel (one per line)<br><textarea name="tunnel_domains" rows="4" cols="50">{e(chr(10).join(pol['tunnel_domains']))}</textarea></label></p>
<button>Save policy</button></form></div>
<div class="card mb"><h2>WireGuard tunnel</h2>{tun}
<form method="post" action="/site/{sid}/policy/tunnel" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{csrf}">
<p><input type="file" name="conf_file" accept=".conf,text/plain"> or paste it:<br><textarea name="conf" rows="5" cols="60" autocomplete="off" spellcheck="false" placeholder="[Interface]&#10;PrivateKey = ...&#10;Address = ...&#10;&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = host:51820"></textarea></p>
<button>Upload tunnel</button></form>
<p class="muted">If the tunnel goes down, the sites on this list stop working (they never fall back to the open internet).</p></div>{script}"""
        self.page("Policy", body, sess)

    def policy_action(self, sess, site, parts, f):
        sid, actor = site["id"], f"web:{sess['user']}"
        if parts == ["policy", "save"]:
            policy.save_policy(sid, f.get("block_domains", ""), self.multi.get("cat", []), f.get("block_vpn") == "1",
                               f.get("ports", ""), f.get("tunnel_domains", ""))
            note, flash = "save", "Policy saved. Run the router commands to apply it."
        elif parts == ["policy", "tunnel"]:
            data = self.files.get("conf_file")
            conf = data.decode("utf-8", "replace") if data else f.get("conf", "")
            tv = policy.set_tunnel(sid, conf)
            note, flash = f"tunnel {tv['endpoint']}", "Tunnel saved. Add the websites to send through it, then run the router commands."
        elif parts == ["policy", "tunnel-clear"]:
            policy.clear_tunnel(sid)
            note, flash = "tunnel removed", "Tunnel removed."
        else:
            return None
        con = self.db()
        with core.tx(con):
            core.audit(con, actor, "policy." + note.split()[0], sid, note if note.startswith("tunnel ") else "")
        con.close()
        return self.policy_page(sess, site, f'<div class="flash ok">{e(flash)}</div>')
