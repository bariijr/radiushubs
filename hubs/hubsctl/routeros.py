"""RouterOS 7 script generator for one Hubs site.

The script is deliberately staged. Section 1 is safe to paste on a live router:
it only ADDS a disabled RADIUS row and a user profile and prints what exists.
Sections 2-4 are separate, commented-out blocks an operator runs on purpose,
in Safe Mode, with an onsite tester. Nothing here recreates the HotSpot,
touches portal files, LAN DHCP, NAT, DNS or the default route.
"""
from __future__ import annotations

import time


def render(site, cfg: dict, secret: str) -> str:
    sid = site["id"]
    tag = f"hubs-{sid}"
    alias, nas = site["radius_alias"], site["nas_ip"]
    hsprof, uprof, wg = site["hotspot_profile"], site["user_profile"], site["wg_iface"]
    peers = [p for p in site["admin_peers"].split(",") if p]
    interim = int(cfg["interim_interval"]) // 60 or 5
    ts = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    winbox = "\n".join(
        f'# /ip firewall filter add chain=input in-interface={wg} src-address={p}/32 protocol=tcp dst-port=8291 '
        f'action=accept comment="{tag} winbox from admin {p}" place-before=<N>'
        for p in peers) or "# (no admin peers recorded for this site: `./hubs site set " + sid + " --admin-peers 10.8.0.4`)"
    return f"""# =====================================================================
# Insider Hubs - RouterOS 7 setup for site: {site['name']} ({sid})
# Generated {ts} by `./hubs routeros {sid}`.
# CONTAINS THE SITE'S RADIUS SECRET. Do not email, commit or paste in chat.
#
# Address plan (WireGuard, management only):
#   this router (NAS / src-address) : {nas}
#   Hubs RADIUS for this site       : {alias}  UDP 1812 auth, 1813 accounting
#   HotSpot server profile          : {hsprof}
#   One-device user profile         : {uprof}  (RADIUS reply Mikrotik-Group={uprof})
# Internet stays on the local WAN. Never add 0.0.0.0/0 or LAN routes to the tunnel.
# =====================================================================

# ---------------------------------------------------------------------
# 0. BEFORE YOU START (read-only checks). Press Ctrl+X for Safe Mode first.
# ---------------------------------------------------------------------
/system resource print
/interface wireguard peers print detail where interface={wg}
#   Expect: allowed-address covering {alias} (e.g. {cfg['vpn_cidr']}), NOT 0.0.0.0/0.
#   If you see 0.0.0.0/0 here, STOP and fix it with the office first - do not
#   disable the tunnel on an offsite router.
/ip address print where interface={wg}
/ip route print where dst-address=0.0.0.0/0
#   Expect: default route via the WAN (ether1 DHCP), not via {wg}.
/ping {alias} count=3 src-address={nas}
#   Ping only proves the tunnel. RADIUS is UDP; ping may succeed even when RADIUS
#   is blocked, and may fail (ICMP not forwarded) when RADIUS works. Use the
#   pilot login in section 3 as the real test.
/radius print detail
#   NOTE which rows are enabled now: the rollback in section 4 re-enables every
#   non-Hubs hotspot row; re-disable any that were disabled before.
/ip hotspot profile print detail where name="{hsprof}"
/ip hotspot user profile print

# ---------------------------------------------------------------------
# 1. SAFE TO PASTE: add the Hubs RADIUS row DISABLED + one-device profile.
#    Does not change authentication yet. Re-running is harmless.
# ---------------------------------------------------------------------
:if ([:len [/radius find comment="{tag}"]] = 0) do={{
  /radius add address={alias} secret="{secret}" service=hotspot src-address={nas} \\
    authentication-port=1812 accounting-port=1813 timeout=3s disabled=yes comment="{tag}"
}}
:if ([:len [/ip hotspot user profile find name="{uprof}"]] = 0) do={{
  /ip hotspot user profile add name="{uprof}" shared-users=1
}} else={{
  /ip hotspot user profile set [find name="{uprof}"] shared-users=1
}}
/radius print detail where comment="{tag}"

# ---------------------------------------------------------------------
# 2. WINBOX over the tunnel (optional, Safe Mode on). Inspect first:
# ---------------------------------------------------------------------
/ip firewall filter print where chain=input
/ip service print where name=winbox
#   Pick <N> = the number of the first input DROP rule, then run (edit <N>):
{winbox}
#   WinBox is still limited by /ip service winbox address=...; it must allow the admin /32.
#   Test from the admin PC: handshake (wg-easy UI) -> ping {nas} -> TCP {nas}:8291.

# ---------------------------------------------------------------------
# 2b. DISCONNECT FROM THE WEBSITE (Hubs "Disconnect"/"Suspend" acts at once).
#     Lets Hubs send RADIUS Disconnect-Request (UDP 3799) from {alias} only.
# ---------------------------------------------------------------------
# /radius incoming set accept=yes port=3799
# /ip firewall filter add chain=input protocol=udp dst-port=3799 src-address={alias} action=accept comment="{tag}: Hubs disconnect" place-before=<N>
#   <N> = first input DROP rule that would match traffic from the tunnel.

# ---------------------------------------------------------------------
# 3. PILOT CUTOVER (onsite tester present, Safe Mode on).
#    While the Hubs row is enabled and the local row disabled, ONLY users that
#    exist in Hubs can log in. Import the site's users first or do this in a
#    quiet window. Existing sessions stay up.
# ---------------------------------------------------------------------
# /ip hotspot profile set [find name="{hsprof}"] use-radius=yes radius-accounting=yes radius-interim-update={interim}m login-by=mac,http-chap,cookie mac-auth-mode=mac-as-username-and-password http-cookie-lifetime=1d
# /ip hotspot user profile set [find name="{uprof}"] add-mac-cookie=no
#   login-by=mac: staff devices added in Hubs as "devices" (MAC) get in without the login
#   page; every other device falls through to the login page. Hubs only accepts a MAC
#   account when the request comes from that MAC (Calling-Station-Id).
# /radius set [find where service~"hotspot" and comment!="{tag}"] disabled=yes
# /radius set [find comment="{tag}"] disabled=no
#   Then: tester forgets the Wi-Fi, reconnects, logs in with the pilot account.
#   Check: /ip hotspot active print detail     (user present)
#          /radius monitor [find comment="{tag}"] once   (accepts/rejects/timeouts counters)
#          /log print where topics~"radius|hotspot"
#   Second device with the same account must be refused (shared-users=1 and Hubs Simultaneous-Use=1).

# ---------------------------------------------------------------------
# 4. ROLLBACK to local authentication (User Manager / previous RADIUS row).
# ---------------------------------------------------------------------
# /radius set [find comment="{tag}"] disabled=yes
# /radius set [find where service~"hotspot" and comment!="{tag}"] disabled=no
#   (If the HotSpot used local users only before, also: /ip hotspot profile set [find name="{hsprof}"] use-radius=no)
#   Failover is NOT automatic: a reachable Hubs server that rejects a user does not fall
#   back to the local row. Use this block to switch back.
"""
