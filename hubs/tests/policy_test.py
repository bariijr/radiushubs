"""Site policy: parsing, validation, secrecy of the tunnel key and the generated router commands (no network)."""
import base64, os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["HUBS_VAR"] = tempfile.mkdtemp()
from hubsctl import core, policy  # noqa: E402
from hubsctl.core import HubsError  # noqa: E402
bad = 0
def check(name, cond):
    global bad
    print(("PASS  " if cond else "FAIL  ") + name); bad += (not cond)
def raises(fn, *a):
    try:
        fn(*a); return False
    except HubsError:
        return True
K = lambda: base64.b64encode(os.urandom(32)).decode()  # noqa: E731
priv, pub, psk = K(), K(), K()
CONF = f"[Interface]\nPrivateKey = {priv}\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = {pub}\nPresharedKey = {psk}\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n"
w = policy.parse_wireguard(CONF)
check("wg config parsed", w["address"] == "10.7.0.2/32" and w["endpoint_host"] == "vpn.example.com" and w["endpoint_port"] == 51820 and w["preshared_key"] == psk)
check("wg config without a peer refused", raises(policy.parse_wireguard, f"[Interface]\nPrivateKey = {priv}\nAddress = 10.7.0.2/32\n"))
check("bad private key refused", raises(policy.parse_wireguard, CONF.replace(priv, "notakey")))
check("bad endpoint refused", raises(policy.parse_wireguard, CONF.replace("vpn.example.com:51820", "x y:99999")))
check("script injection in endpoint refused", raises(policy.parse_wireguard, CONF.replace("vpn.example.com", 'a";/system reset-configuration;"')))
check("tunnel view never contains a key except the public one", priv not in str(policy.tunnel_view(w)) and psk not in str(policy.tunnel_view(w)))
check("domains normalised, dedup, wildcards stripped", policy.parse_domains("Example.com\n*.example.com\nfoo.org.\n") == ["example.com", "foo.org"])
check("bad domain refused (no shell characters)", raises(policy.parse_domains, 'a.com"; /x'))
check("ports validated", policy.parse_ports("tcp/25 udp/6881-6889") == ["tcp/25", "udp/6881-6889"] and raises(policy.parse_ports, "tcp/99999") and raises(policy.parse_ports, "icmp/1"))
sid = "p1"; core.private_dir(core.site_dir(sid)); core.site_db(sid, create=True).close()
check("tunnel list needs a tunnel", raises(policy.save_policy, sid, "", [], False, "", "netflix.com"))
policy.set_tunnel(sid, CONF)
pol = policy.save_policy(sid, "bad.example\n", ["Adult"], True, "tcp/25", "netflix.com")
check("policy file is private", oct(os.stat(core.site_dir(sid) / "db" / "policy.json").st_mode & 0o777) == "0o600")
sc = policy.router_script({"id": sid, "name": "T"}, pol)
check("block list and categories become NXDOMAIN with subdomains", "name=bad.example match-subdomain=yes type=NXDOMAIN" in sc and "pornhub.com" in sc)
check("VPN blocking adds provider names and protocol ports", "nordvpn.com" in sc and "dst-port=1194" in sc and "protocol=gre" in sc)
check("tunnel: interface, peer, routing mark, masquerade and fail-closed route", "private-key=\"" + priv in sc and "routing-table=hubs-vpn" in sc
      and "new-routing-mark=hubs-vpn" in sc and "address-list=hubs-via-vpn" in sc and "out-interface=hubs-vpn action=masquerade" in sc)
check("script is idempotent (clears its own entries first)", 'remove [find where comment="hubs-policy"]' in sc)
policy.clear_tunnel(sid)
sc2 = policy.router_script({"id": sid, "name": "T"}, policy.load(sid))
check("clearing the tunnel drops the key from the script", priv not in sc2 and "mark-routing" not in sc2)
sys.exit(1 if bad else 0)
