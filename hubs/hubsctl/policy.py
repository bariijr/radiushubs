"""Site policy: block lists, VPN blocking, and routing chosen sites through the client's own WireGuard tunnel.

Hubs never enforces traffic itself. It stores the policy, then generates idempotent RouterOS 7 commands (>= 7.5):
blocked names answer NXDOMAIN on the router (it is every guest's resolver, see dnslog.router_script), and names to
tunnel are put in an address list that a routing mark sends out of the client's WireGuard interface.
Stored per site in <site>/db/policy.json (0600). The WireGuard private key is never shown again after upload.
"""
from __future__ import annotations

import base64
import json
import os
import re

from . import core, dnslog
from .core import HubsError

BLOCK_CATEGORIES = ("Adult", "File sharing", "VPN & proxy", "Ads & trackers", "Games", "Social", "Video & streaming")
VPN_PORTS = (("udp", "1194", "OpenVPN"), ("tcp", "1194", "OpenVPN"), ("tcp", "1723", "PPTP"), ("udp", "1701", "L2TP"),
             ("udp", "500", "IPsec"), ("udp", "4500", "IPsec NAT-T"), ("udp", "51820", "WireGuard default"))
KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
HOST_RE = re.compile(r"^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
ADDR_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$")
MAX_DOMAINS = 500
DEFAULT = {"block_domains": [], "block_categories": [], "block_vpn": False, "block_ports": [], "tunnel_domains": [], "tunnel": None}


def _path(site_id: str):
    return core.site_dir(site_id) / "db" / "policy.json"  # the admin container only mounts db/


def load(site_id: str) -> dict:
    p = _path(site_id)
    data = json.loads(p.read_text()) if p.exists() else {}
    return {**DEFAULT, **data}


def _save(site_id: str, pol: dict) -> None:
    p = _path(site_id)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(pol, f)
    os.chmod(p, 0o600)


def parse_domains(text: str, what: str = "list") -> list[str]:
    out: list[str] = []
    for line in (text or "").replace(",", "\n").splitlines():
        v = line.strip().lower().rstrip(".")
        if v.startswith("*."):
            v = v[2:]
        if not v:
            continue
        if not dnslog.DOMAIN_RE.match(v):
            raise HubsError(f"'{line.strip()[:40]}' is not a domain name (in the {what}); use names like example.com")
        if v not in out:
            out.append(v)
    if len(out) > MAX_DOMAINS:
        raise HubsError(f"at most {MAX_DOMAINS} domains per list")
    return out


def parse_ports(text: str) -> list[str]:
    out = []
    for tok in (text or "").replace(",", " ").split():
        m = re.match(r"^(tcp|udp)/(\d{1,5})(-\d{1,5})?$", tok.lower())
        if not m or not all(0 < int(x) < 65536 for x in re.findall(r"\d+", tok)):
            raise HubsError(f"'{tok[:30]}' is not a port rule; use tcp/25 or udp/6881-6889")
        out.append(tok.lower())
    if len(out) > 40:
        raise HubsError("at most 40 port rules")
    return out


def parse_wireguard(conf: str) -> dict:
    """Standard wg-quick file. Keeps only what the router needs; rejects anything malformed."""
    if len(conf) > 8192:
        raise HubsError("that file is too large to be a WireGuard config")
    sec, iface, peers = None, {}, []
    for raw in conf.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.lower() == "[interface]":
            sec = iface
        elif line.lower() == "[peer]":
            sec = {}
            peers.append(sec)
        elif "=" in line and sec is not None:
            k, v = line.split("=", 1)
            sec[k.strip().lower()] = v.strip()
    if len(peers) != 1:
        raise HubsError("the config must have exactly one [Peer]")
    p = peers[0]
    if not KEY_RE.match(iface.get("privatekey", "")):
        raise HubsError("[Interface] PrivateKey is missing or not a WireGuard key")
    if not KEY_RE.match(p.get("publickey", "")):
        raise HubsError("[Peer] PublicKey is missing or not a WireGuard key")
    psk = p.get("presharedkey", "")
    if psk and not KEY_RE.match(psk):
        raise HubsError("[Peer] PresharedKey is not a WireGuard key")
    addr = next((a.strip() for a in iface.get("address", "").split(",") if ADDR_RE.match(a.strip())), "")
    if not addr:
        raise HubsError("[Interface] Address needs an IPv4 address such as 10.7.0.2/32")
    host, _, port = p.get("endpoint", "").rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536 or not HOST_RE.match(host.strip("[]")):
        raise HubsError("[Peer] Endpoint must look like vpn.example.com:51820")
    try:
        base64.b64decode(iface["privatekey"], validate=True)
    except ValueError:
        raise HubsError("PrivateKey is not valid base64") from None
    return {"private_key": iface["privatekey"], "address": addr, "public_key": p["publickey"], "preshared_key": psk,
            "endpoint_host": host.strip("[]"), "endpoint_port": int(port), "keepalive": 25}


def tunnel_view(t: dict | None) -> dict | None:
    """What may be shown on screen: everything except the keys."""
    if not t:
        return None
    return {"address": t["address"], "endpoint": f"{t['endpoint_host']}:{t['endpoint_port']}", "public_key": t["public_key"],
            "has_psk": bool(t.get("preshared_key"))}


def save_policy(site_id: str, block_domains: str, categories: list[str], block_vpn: bool, ports: str, tunnel_domains: str) -> dict:
    pol = load(site_id)
    pol["block_domains"] = parse_domains(block_domains, "block list")
    pol["block_categories"] = [c for c in categories if c in BLOCK_CATEGORIES]
    pol["block_vpn"] = bool(block_vpn)
    pol["block_ports"] = parse_ports(ports)
    pol["tunnel_domains"] = parse_domains(tunnel_domains, "tunnel list")
    if pol["tunnel_domains"] and not pol["tunnel"]:
        raise HubsError("upload a WireGuard config first, or clear the 'send through tunnel' list")
    _save(site_id, pol)
    return pol


def set_tunnel(site_id: str, conf: str) -> dict:
    pol = load(site_id)
    pol["tunnel"] = parse_wireguard(conf)
    _save(site_id, pol)
    return tunnel_view(pol["tunnel"])


def clear_tunnel(site_id: str) -> None:
    pol = load(site_id)
    pol["tunnel"], pol["tunnel_domains"] = None, []
    _save(site_id, pol)


def blocked_names(pol: dict) -> list[str]:
    names = list(pol["block_domains"])
    cats = list(pol["block_categories"]) + (["VPN & proxy"] if pol["block_vpn"] else [])
    for c in cats:
        names += dnslog.CATEGORIES.get(c, "").split()
    return sorted(set(names))


def router_script(site: dict, pol: dict, lan_if: str = "bridge") -> str:
    """Idempotent: removes every 'hubs-policy' entry first, then adds the current policy. Needs RouterOS >= 7.5."""
    names, ports, t = blocked_names(pol), list(pol["block_ports"]), pol["tunnel"]
    if pol["block_vpn"]:
        ports += [f"{proto}/{port}" for proto, port, _ in VPN_PORTS]
    L = [f"# Insider Hubs site policy for {site['name']} ({site['id']}). Safe to re-run; it replaces the previous policy.",
         "# RouterOS 7.5 or newer. Open Safe Mode (Ctrl+X) first. Run the 'force DNS' commands from the Browsing tab first,",
         "# because blocking and tunnelling rely on the router answering every device's DNS.",
         "# CONTAINS THE WIREGUARD PRIVATE KEY (if a tunnel is set). Do not paste in chat or commit.",
         f':local lanIf "{lan_if}"',
         '/ip dns static remove [find where comment="hubs-policy"]',
         '/ip firewall filter remove [find where comment="hubs-policy"]',
         '/ip firewall mangle remove [find where comment="hubs-policy"]',
         '/ip firewall nat remove [find where comment="hubs-policy"]',
         '/ip firewall address-list remove [find where comment="hubs-policy"]']
    for n in names:
        L.append(f'/ip dns static add name={n} match-subdomain=yes type=NXDOMAIN comment="hubs-policy"')
    for spec in ports:
        proto, rng = spec.split("/")
        L.append(f'/ip firewall filter add chain=forward in-interface=$lanIf protocol={proto} dst-port={rng} action=reject '
                 f'reject-with=icmp-admin-prohibited comment="hubs-policy" place-before=0')
    if pol["block_vpn"]:
        L += ['/ip firewall filter add chain=forward in-interface=$lanIf protocol=gre action=drop comment="hubs-policy" place-before=0',
              '/ip firewall filter add chain=forward in-interface=$lanIf protocol=ipsec-esp action=drop comment="hubs-policy" place-before=0']
    if t and pol["tunnel_domains"]:
        L += ["# Send the listed sites out of the client's own WireGuard tunnel. If the tunnel is down these sites stop working (fail closed).",
              ':if ([:len [/interface wireguard find where name=hubs-vpn]] = 0) do={ /interface wireguard add name=hubs-vpn mtu=1420 comment="hubs-policy" }',
              f'/interface wireguard set [find name=hubs-vpn] private-key="{t["private_key"]}"',
              '/interface wireguard peers remove [find where interface=hubs-vpn]',
              f'/interface wireguard peers add interface=hubs-vpn public-key="{t["public_key"]}" endpoint-address={t["endpoint_host"]} '
              f'endpoint-port={t["endpoint_port"]} allowed-address=0.0.0.0/0 persistent-keepalive={t["keepalive"]}s'
              + (f' preshared-key="{t["preshared_key"]}"' if t.get("preshared_key") else "") + ' comment="hubs-policy"',
              f'/ip address remove [find where interface=hubs-vpn]',
              f'/ip address add address={t["address"]} interface=hubs-vpn comment="hubs-policy"',
              ':if ([:len [/routing table find where name=hubs-vpn]] = 0) do={ /routing table add name=hubs-vpn fib }',
              '/ip route remove [find where routing-table=hubs-vpn]',
              '/ip route add dst-address=0.0.0.0/0 gateway=hubs-vpn routing-table=hubs-vpn comment="hubs-policy"',
              '/ip firewall nat add chain=srcnat out-interface=hubs-vpn action=masquerade comment="hubs-policy"',
              '/ip firewall mangle add chain=prerouting in-interface=$lanIf dst-address-list=hubs-via-vpn action=mark-routing '
              'new-routing-mark=hubs-vpn passthrough=no comment="hubs-policy"']
        for d in pol["tunnel_domains"]:
            L.append(f'/ip dns static add name={d} match-subdomain=yes type=FWD forward-to=1.1.1.1 address-list=hubs-via-vpn comment="hubs-policy"')
    else:
        L.append("# No tunnel policy: any earlier tunnel entries above were removed. Remove the interface with: /interface wireguard remove [find name=hubs-vpn]")
    L += ["/ip dns cache flush",
          "# Check: /ip dns static print where comment=hubs-policy ; /interface wireguard peers print ; /ip firewall address-list print where list=hubs-via-vpn"]
    return "\n".join(L) + "\n"
