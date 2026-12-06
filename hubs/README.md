# Insider Hubs: per-site RADIUS for MikroTik HotSpot

Hubs checks HotSpot logins for each site against its own FreeRADIUS 3.2 container, over the existing WireGuard management VPN. A small admin website (`hubs.insider.co.tz`) and a CLI (`./hubs`) manage sites and users.

The pilot deliberately leaves out billing, payments, SMS, Redis and vouchers. Those live in the legacy `insiderhubs` and `hubsOS` packages, which are not needed for anything below.

## Contents

1. [Architecture](#architecture)
2. [Prerequisites](#prerequisites)
3. [30-minute pilot runbook](#30-minute-pilot-runbook)
4. [Three-site address worksheet](#three-site-address-worksheet)
5. [Command reference](#command-reference)
6. [Admin website, NPM and the portal tile](#admin-website-npm-and-the-portal-tile)
7. [RouterOS script](#routeros-script)
8. [Staff devices: MAC sign-in](#staff-devices-mac-sign-in)
9. [Plans, vouchers, monitoring and reports](#plans-vouchers-monitoring-and-reports)
10. [Branded login page, self-registration, password change](#branded-login-page-self-registration-password-change)
11. [One session per account](#one-session-per-account)
12. [Data, backup, restore, retention, upgrades](#data-backup-restore-retention-upgrades)
13. [Routing prerequisites and other VPN layouts](#routing-prerequisites-and-other-vpn-layouts)
14. [Troubleshooting](#troubleshooting)
15. [Tests](#tests)

---

## Architecture

```
 MikroTik (site router, WG peer 10.8.0.13)                Docker host 107.174.35.100
 ─────────────────────────────────────────                ─────────────────────────────────────────────
 HotSpot (HTTP-CHAP / HTTPS)                               wg-easy container (wg0 10.8.0.1/24, UDP 5001)
   │ RADIUS: src 10.8.0.13 → dst 10.8.0.101:1812/1813 ══WG══▶ │ iptables (added by `./hubs vpn-link apply`):
   │                                                         │  DNAT 10.8.0.101 → 172.31.250.11, only if src = 10.8.0.13
   │ internet: local WAN (ether1), unchanged                 │  no MASQUERADE into the hubs network (source IP kept)
                                                             │  FORWARD into hubs net: only DNATed RADIUS from that NAS
                                                             ▼
                                        docker network "hubs-radius" 172.31.250.0/24 (no published ports)
                                          hubs_radius_am_electrical 172.31.250.11  ─ var/sites/am-electrical/{raddb,db}
                                          hubs_radius_site_2        172.31.250.12  ─ var/sites/site-2/{raddb,db}
                                          hubs_radius_site_3        172.31.250.13  ─ var/sites/site-3/{raddb,db}

                                        docker network "web-proxy"
                                          nginx_proxy_manager ──HTTPS──▶ hubs_admin:8080 (no published port)
```

**One site is one tenant, served by one container.** Each RADIUS container mounts only its own config and its own SQLite database. Its `clients.conf` has exactly one client: the site router's `/32` and that router's own generated secret. That gives four independent layers of separation:

1. wg-easy rewrites the site's RADIUS address to its container only when the packet comes from that site's router address.
2. wg-easy drops everything else headed for the hubs network, including direct hits on container IPs from any VPN peer.
3. FreeRADIUS answers only the one client address it knows, and checks the secret and Message-Authenticator. Requests without Message-Authenticator are dropped.
4. Each site has its own database, so `pilot1` at site A and `pilot1` at site B are different accounts.

**Other design points:**

- **Source address:** the router's real VPN address reaches FreeRADIUS. Accounting rows record the packet's source IP, never an address the router claims in the packet.
- **Passwords:** HTTP-CHAP needs password material the server can read back, so user passwords are stored in the clear inside each site's SQLite file. The file and its folders are `0600`/`0700`, and backups must be encrypted before they leave the host. Login records never store passwords, and logs never print them.
- **Privileges:** containers drop all capabilities except what the entrypoint needs. That is `NET_ADMIN`, to add one `/32` return route, plus the capabilities to switch user. FreeRADIUS then runs as uid 1000 on a read-only root filesystem.
- **Admin site:** the admin app has no Docker socket and no RADIUS secrets. It can stop or crash without affecting logins, which the tests prove.
- **Config changes:** `./hubs apply` renders the new config, validates it with `freeradius -XC` in a throwaway container, keeps the previous version as last-known-good (`raddb.lkg`), and restarts only the sites that changed. User changes never need a restart, because FreeRADIUS reads users live from SQLite.

**Data model.** The control database holds `tenants`, `sites`, `admins`, `admin_sessions`, `audit` and `settings`. `sites.tenant_id` allows several sites per tenant later, and `sites.links` (JSON) is reserved for linking to Net, ESD and Cleanup. Each site database uses the standard FreeRADIUS SQL schema plus a `hubs_users` table for metadata.

## Prerequisites

- Ubuntu with Docker Engine and the Compose v2 plugin, and Python 3.10+ on the host. The CLI uses only the standard library.
- A user in the `docker` group. Hubs never needs sudo in wg-easy mode.
- WireGuard is running (wg-easy container `wg-easy`), and each site router is already a peer with a fixed `/32`. AM Electrical is `10.8.0.13`.
- The router's peer `allowed-address` covers the RADIUS address. Check it, don't assume it (see the script's section 0).
- Nginx Proxy Manager on the external network `web-proxy`, for the admin website. It is optional: the CLI works without DNS or the website.
- Images: the `freeradius/freeradius-server:3.2.7` digest pinned in `radius/Dockerfile`, which adds only `iproute2`, and a pinned `python:3.11-slim` for the admin app. Each builds in under a minute; build them one at a time.

## 30-minute pilot runbook

Times are targets. The pilot needs the WireGuard handshake to be up, plus an onsite tester with a phone.

| Min | Step | Command / action |
|---|---|---|
| 0–3 | Get the code, check prerequisites | `cd /opt/stacks/radiushubs/hubs && docker compose version && ./hubs --help` |
| 3–6 | Write the site file (outside git) | `cp sample/sites.example.json var/sites.json` (create `var/` first: `mkdir -m 700 var`), then edit: keep AM Electrical and delete site-2/3 until their router IPs are known |
| 6–10 | Set up: validates addresses against live wg-easy peers, generates secrets, builds the RADIUS image, validates config | `./hubs setup --config var/sites.json` |
| 10–12 | Start RADIUS (no public ports) | `./hubs up` |
| 12–14 | Link wg-easy to the hubs network (**changes the live VPN container's network and firewall; get approval first**) | `./hubs vpn-link print` (review) then `./hubs vpn-link apply` then `./hubs status` |
| 14–15 | Create the fictional pilot account | `./hubs user add am-electrical pilot1 --note "pilot"` (password shown once) |
| 15–17 | Write the router script | `./hubs routeros am-electrical` → `var/sites/am-electrical/routeros/am-electrical.rsc` |
| 17–22 | On the router, in WinBox/terminal with **Safe Mode** on: paste sections 0 and 1 only | adds a **disabled** Hubs RADIUS row and the `hubs-1dev` profile; changes nothing live |
| 22–27 | Pilot cutover, quiet window, tester on site: paste section 3 | the tester reconnects and logs in as `pilot1`; `./hubs status` shows last auth/accounting |
| 27–30 | Check the one-device rule, then roll back or stay | a second phone with `pilot1` must be refused; paste section 4 to return to local auth |

**Leave AM Electrical on local authentication** until its internet and WinBox access work. While the Hubs row is enabled, only accounts that exist in Hubs can log in, so import the 33 existing accounts first (see [Migration](#migrating-existing-user-manager-accounts)) or keep the pilot short.

Admin website, when DNS and NPM are ready: `./hubs admin add <you> --role platform`, then `./hubs up --with-admin`, then the [NPM settings](#admin-website-npm-and-the-portal-tile).

## Three-site address worksheet

Fill this in from the live VPN. `./hubs setup` refuses addresses that are unassigned, duplicated or colliding.

| | AM Electrical | Site 2 | Site 3 |
|---|---|---|---|
| Site id | `am-electrical` | `site-2` | `site-3` |
| Router WG peer IP (NAS, `src-address`) | `10.8.0.13` (verified as a wg-easy peer 2026-12-03) | ____ (from wg-easy) | ____ |
| Hubs RADIUS address (server side, not a peer) | `10.8.0.101` | `10.8.0.102` | `10.8.0.103` |
| Container IP (assigned automatically) | `172.31.250.11` | `.12` | `.13` |
| HotSpot server profile | `hsprof1` (check `/ip hotspot profile print`) | ____ | ____ |
| Router WG interface | `wireguard1` (check) | ____ | ____ |
| Admin peers allowed to WinBox | `10.8.0.4` | ____ | ____ |
| Router OS | RouterOS 7.25.2 | ____ | ____ |

`10.8.0.101` to `.103` sit inside wg-easy's `10.8.0.0/24` pool. wg-easy hands out addresses in order and is at `.13` today, so it would reach `.101` only after about 88 more clients. Check `./hubs status` after adding many peers. If wg-easy ever assigns `.101`, setup and `site set` will refuse the collision.

## Command reference

```bash
./hubs setup [--config FILE] [--skip-peer-check]   # guided (no --config) or repeatable; never overwrites sites/secrets
./hubs up [radius-<site> ...] [--with-admin]       # start containers
./hubs apply [site]                                # re-render, validate, restart changed sites only
./hubs rollback <site>                             # restore last-known-good config
./hubs status                                      # containers, last auth/accounting, vpn-link, host exposure
./hubs vpn-link check|apply|print                  # wg-easy forwarding rules (apply after wg-easy restarts)

./hubs site list
./hubs site add <id> --name N --nas-ip IP --alias IP [--hotspot-profile P] [--admin-peers a,b]
./hubs site set <id> [--nas-ip|--alias|--name|--hotspot-profile|--admin-peers]  # explicit change; then apply
./hubs site rotate-secret <id>                      # then apply + update router

./hubs user list <site>                            # never shows passwords
./hubs user add <site> <user> [--note T] [--password-stdin | --password-file F]
./hubs user reset <site> <user> [...]              # new password, shown once
./hubs user disable|revoke|enable|delete <site> <user>
./hubs import <site> users.csv --dry-run           # validate only
./hubs import <site> users.csv --passwords-out F   # all-or-nothing; generated passwords to F (0600)

./hubs admin add <name> --role platform|site [--sites a,b]
./hubs admin set <name> [--role platform|site] [--sites a,b]   # change role / assigned sites
./hubs admin passwd|disable|enable <name>; ./hubs admin list
./hubs reconcile [--quiet] [--close-stale 900]     # cron worker: activate web site requests, vpn-link, stale sessions
./hubs routeros <site> [--out F]                   # RouterOS .rsc (0600, contains secret)
./hubs sessions <site> [--all] [--close-stale SECONDS]
./hubs backup [--out F]; ./hubs prune [--postauth-days 90] [--acct-days 400]
./hubs audit; ./hubs config show|set k=v
```

When a multi-site `setup` fails, the error names the site. Sites before it are saved. Fix the input and re-run the same command: existing sites are skipped, with their ids, users and secrets kept.

### Migrating existing User Manager accounts

Export the 33 accounts from User Manager to a CSV with `username,password,note`. Keep the file outside git, mode `0600`. Then:

```bash
./hubs import am-electrical /secure/path/am-users.csv --dry-run
./hubs import am-electrical /secure/path/am-users.csv
shred -u /secure/path/am-users.csv
```

Existing passwords keep working when they are 6–64 printable characters with no spaces. Rows without a password get a generated one, which requires `--passwords-out`. If any row is bad, nothing is written.

The Level 4 local session cap becomes one session per account in Hubs. Anything different (for example 2 devices) is a follow-up: it would need a per-user `Simultaneous-Use` value and a matching RouterOS user profile.

## Admin website, NPM and the portal tile

```bash
./hubs admin add bminja --role platform           # prompts for a 12+ char password; no default accounts exist
./hubs admin add am-manager --role site --sites am-electrical
./hubs up --with-admin                            # container hubs_admin on web-proxy, no host port
```

**NPM proxy host** (needs a DNS A record `hubs.insider.co.tz` → `107.174.35.100`):

- Domain `hubs.insider.co.tz`, scheme `http`, forward host `hubs_admin`, port `8080`.
- Block Common Exploits on, Websockets off.
- SSL: request a new Let's Encrypt certificate, with Force SSL and HTTP/2 on. HSTS is optional.
- Advanced (recommended): `proxy_set_header X-Real-IP $remote_addr;`. NPM already sets it in its default location.

After creating or recreating `hubs_admin`, run `docker exec nginx_proxy_manager nginx -s reload`, because NPM caches upstream IPs.

**Portal tile** (apps.insider.co.tz): a superuser adds an app with key `hubs`, name `Hubs`, URL `https://hubs.insider.co.tz`. To also put Hubs behind the portal's single login, paste `insider/portal/npm-gate/gate.conf.template` into the Hubs proxy host's Advanced tab, with `__APP__` = `hubs` and `__SECRET__` = the header secret. Hubs keeps its own login on top of that, and does not trust `X-Portal-User`.

### Managing from the website

**Platform admins** can:

- **Add a site** with **+ Add site** on the Sites page. The form suggests the next free RADIUS address. The site shows as *pending* until the server activates it: the server-side worker `./hubs reconcile` checks the router against the live WireGuard peers, generates the secret, validates the config, starts the container and adds the VPN rule. It runs from cron, typically every 2 minutes. On failure the card shows the reason, for example "NAS IP is not assigned to any WireGuard peer". The website itself never gets Docker or VPN privileges.
- **Manage admins** on the **Admins** page: create site admins and tick the sites each one manages, change role, disable or enable, and reset the fallback password (shown once). Use the same username as in Insider Apps so they sign in through the portal. The last active platform admin can't be disabled or demoted.

**Every admin, for their own sites,** can use **Bulk import (CSV)** on the site page. Upload a file or paste text with the columns `username,password,note`, check it, then confirm. If any row is wrong, nothing is imported; generated passwords are shown once.

Install the worker (one cron line does everything):

```
*/2 * * * * cd /opt/stacks/radiushubs/hubs && ./hubs reconcile --quiet >> var/cron.log 2>&1
```

Each run activates pending sites, re-applies the wg-easy rules if wg-easy restarted, and closes sessions with no accounting update for 15 minutes (`--close-stale 900`).

The website offers:

- Sign-in, with a lockout after 5 failures for 15 minutes, plus a per-IP limit.
- Site cards showing last auth and last accounting.
- A per-site user list where you can add a user (password shown once), enable/disable, and reset.
- The RouterOS script download and the audit log, for platform admins only.

## RouterOS script

`./hubs routeros <site>`, or **Download RouterOS script** on the site page for platform admins, produces one `.rsc` file per site:

| Section | What it does | Safe to paste? |
|---|---|---|
| 0 | Read-only checks: WG peer allowed-address (must not be `0.0.0.0/0`), default route via WAN, ping, existing RADIUS rows and profiles | yes |
| 1 | Adds the Hubs RADIUS row (`service=hotspot`, `src-address`=NAS IP, ports 1812/1813, **disabled**), and creates or sets user profile `hubs-1dev` with `shared-users=1` | yes; idempotent |
| 2 | WinBox from the admin `/32` over the tunnel: inspect, then insert above the first input drop (`place-before=<N>`) | commented; edit `<N>` |
| 3 | Pilot: HotSpot profile `use-radius=yes radius-accounting=yes radius-interim-update=5m`, disable other hotspot RADIUS rows, enable Hubs | commented; on purpose, Safe Mode |
| 4 | Rollback to local authentication | commented |

The router's own admin login (`/user aaa`) is never touched. The script never recreates the HotSpot, never touches portal files, DHCP, NAT or DNS, and never changes the default route. **Failover is not automatic.** A reachable Hubs server that rejects a user does not hand over to the local row. Use section 4.

The RADIUS reply sets `Mikrotik-Group = hubs-1dev`, which maps to that HotSpot user profile; the tests confirm it is in the reply. On the router, confirm with `/ip hotspot active print detail` during the pilot. The script's commands follow RouterOS 7 syntax but have **not been run on a router yet**: read the output of each step.

## Staff devices: MAC sign-in

Staff and office devices (printers, POS, PCs, staff phones) can get internet without
the login page. Add them in Hubs as **devices** by MAC address: on the site page
(**Add device**), with `./hubs user add <site> AA:BB:CC:11:22:33 --note office-printer`,
or a CSV with columns `mac,note`. Any MAC form is accepted (`aa-bb-..`, `aa:bb:..`,
`aabb.ccdd.eeff`) and stored as `AA:BB:CC:DD:EE:FF`, the form MikroTik sends.

On the router the HotSpot profile needs `login-by=mac,http-chap,cookie` and
`mac-auth-mode=mac-as-username-and-password` (section 3 of the generated script).
The router then asks Hubs about each new device's MAC first; unknown MACs are rejected
and get the normal login page.

- A device account is accepted only when `Calling-Station-Id` (the real client MAC)
  equals it, so typing a staff MAC into the login page from a phone does not work.
- Disable/enable/delete work like any user. Device accounts have no password to reset.
- If Hubs or the tunnel is down, MAC devices lose internet too. For devices that must
  never go offline, also add a local bypass on the router:
  `/ip hotspot ip-binding add mac-address=AA:BB:CC:11:22:33 type=bypassed comment="pos"`.
- Phones use a random ("private") MAC per Wi-Fi network: turn it off for this network.
- MAC addresses can be spoofed by a determined user; use this for staff devices, not as
  strong authentication.

## Plans, vouchers, monitoring and reports

**Plans** (per site, website *Plans* tab or `./hubs plan set SITE NAME --rate 512k/512k --daily-minutes 30
--validity-hours 24`): speed (`Mikrotik-Rate-Limit`, upload/download), online minutes per calendar day (reset at
midnight Africa/Dar_es_Salaam) and validity counted from the first login. Every account is on one plan
(`standard` = no limits). Changes apply from the next login; nothing restarts. Limits are enforced by FreeRADIUS
`sqlcounter` (`dailycounter`, `expire_on_login`) from the accounting data, and the router gets `Session-Timeout`
for the time left.

**Vouchers** (*Vouchers* tab or `./hubs voucher make SITE --plan daypass --count 50`): 10-digit codes, username =
password = code, one device at a time, limits from the plan (24 valid hours = a day pass from first use). Print
from the batch page (browser Print / PDF). *Disable unused* kills a lost batch.

**Online now** (*Online* tab or `./hubs online SITE`): user, device MAC and IP, plan, time and data.
*Disconnect* / *Suspend* (or `./hubs kick SITE USER`) queue a RADIUS Disconnect-Request; `./hubs reconcile`
(cron, every 2 min) sends it to the router from the site's RADIUS alias (SNAT in wg-easy, chain `HUBS-SNAT`).
The router needs `/radius incoming set accept=yes` and an input rule for UDP 3799 from the alias (script
section 2b).

**Reports** (*Reports* tab or `./hubs report SITE --days 30 [--csv FILE]`): sessions, people/devices, time,
data, login results, per day and top users; CSV of every session (formula-safe). The dashboard shows today's
totals across all sites.

**Export / re-import**: *Download users (CSV)* (or `./hubs export SITE FILE`) gives every user and device as
`username,password,plan,status,note` with passwords blank. Edit and upload it on *Bulk import*: new usernames
are added, existing ones updated; a blank password keeps the current one.

## Branded login page, self-registration, password change

**Login page tab** (per site): logo (PNG/JPEG/SVG, max 150 KB; SVGs with scripts are refused), title,
welcome text, two colours, footer, and switches for the "Have a code?" box, the **Register** link and the
**Change password** link. Hubs generates the router's HotSpot files (`login.html`, `status.html`,
`alogin.html`, `logout.html`, `error.html`, `md5.js`, `hubs-logo.*`). The tab shows RouterOS commands that
`/tool fetch` them into the HotSpot folder (default `flash/hotspot`) and add a walled-garden entry for
`hubs.insider.co.tz`. Re-run them after every branding change. Undo: `/ip hotspot reset-html hotspot1`.
The login page still signs in with HTTP-CHAP (the password is hashed in the browser).

**Public pages** live under `https://hubs.insider.co.tz/p/<site>/` and need no admin login:

| Path | What |
|---|---|
| `/p/<site>/register` | guest asks for access: name, phone (normalised to 255…), optional note, consent; device MAC comes from the HotSpot link |
| `/p/<site>/r/<token>` | the guest's waiting page; refreshes every 15 s and shows the login **once** after approval |
| `/p/<site>/password` | a Wi-Fi user changes their own password (normal accounts only; not devices or codes) |
| `/p/<site>/hotspot/<file>` | the files the router downloads |

NPM must serve `/p/` **without** the portal gate (see the `location ^~ /p/` block in the host's Advanced
config, which also blanks every `X-Portal-*` header). The public code never reads the admin session or
portal headers. Forms carry a signed 2-hour token (key `var/control/web.key`) and an Origin check.
Limits: 30 registrations per site per 10 min, 50 pending per site, one pending request per phone;
password change locks an account after 5 wrong attempts for 15 min (60 attempts per site per 15 min).
Limits are per site and account, not per IP: every guest of a site shares the site's public IP.

**Registrations tab**: approve (choose username, default the local phone number `07…`, and plan) or reject
(optional reason shown to the guest). Only a hash of the guest's link token is stored. The generated
password is shown to the admin and kept until the guest's page shows it once (cleared after 7 days if never
collected). `./hubs prune` deletes decided requests (names and phones) after 90 days.

## Tenants, people and sign-in (phase 3)

- **Tenants** own one or more sites. Each has a public portal at `https://hubs.insider.co.tz/<address>` (display name, logo,
  contact phone and email, links to Register / Change password). The address is chosen on **Add site** (default: the site id),
  is unique, and cannot be a reserved word (`admin`, `login`, `p`, ...). Tenant admins (role "Tenant admin" on the Admins page)
  sign in at `/<address>/admin` and see only their tenant's sites. Hubs finds the tenant by Host name first and path second,
  so custom domains (`tenant_domains` table) can be added without changing pages. `/p/<site>/...` keeps working for routers.
- **People**: first, optional middle and last name, phone and/or email (one is required), username defaults to first letter +
  surname (a number is added if taken). A person signs in with username, phone or email: RADIUS maps phone/email through
  `hubs_aliases` (policy `hubs_alias`); accounting is stored under the username, and the typed name is kept
  (`radacct.connectinfo_start`) so disconnects use what the router knows. Bulk import/export has the same columns.
- **Clear errors**: admin login and the Wi-Fi login page say "Username not found", "Wrong password", "disabled", "time used up",
  "expired" (RADIUS `Reply-Message`). An unknown username cannot also be reported as "both wrong" because the password cannot be
  checked without an account.
- **Admin sessions**: Settings page (platform): idle timeout (default 30 min) and maximum session per role, "sign out everyone".
  Only failed sign-ins count toward the per-IP limit.
- **Notifications**: SMTP and SMS settings in `var/control/notify.json` (0600). SMS presets: Beem Africa; custom HTTP template for
  Notify Africa, Airtel Tanzania or any gateway (https, public hosts only, no redirects). Logins can be sent on add, approval
  and on demand.
- **NPM** (needed once, to publish tenant addresses): gate only the platform area; see `docs` note in the deploy message.

## Browsing log and site policy (phase 4)

- **Browsing tab**: the router forces all client DNS through itself, blocks DNS-over-TLS and known DNS-over-HTTPS servers, and posts DNS lookups
  to `/p/<site>/dnslog` (per-site token header). Hubs keeps only per-day, per-person base-domain counts with a category, for 90 days
  (`core.DNS_RETENTION_DAYS`, pruned nightly). The login and registration pages tell guests. `./hubs r2 set|test|lifecycle|push` copies finished days to Cloudflare R2.
- **Policy tab**: block lists, categories, common-VPN blocking, port blocks, and sending chosen sites through a WireGuard tunnel the client uploads
  (wg-quick file; the private key is stored in `db/policy.json` 0600 and never shown again). Everything is generated as idempotent RouterOS >= 7.5 commands;
  blocked names answer NXDOMAIN, tunnelled names go through a routing mark; tunnel down = those sites fail closed.

## One session per account

**Enforced now (pilot default: refuse the second device):**

- **Hubs:** `Simultaneous-Use := 1` for every user, counted from the site's open accounting sessions. A second login while a session is open gets Access-Reject. This is tested.
- **RouterOS:** `shared-users=1` on `hubs-1dev`, which acts as a second guard.
- **Stale sessions:** a lost Stop packet can block a user. The NAS sends Accounting-On after a reboot, which closes that NAS's sessions. To close sessions with no update for, say, 15 minutes: `./hubs sessions <site> --close-stale 900`. With 5-minute interim updates, that suits a cron job every 5 minutes.

**Follow-up, not built yet: "newest device takes over", behind a flag.** None of the following exists yet, and it must not be claimed to work until it has been tested with two real devices:

1. Validate the new credentials first; never disconnect on a bad password.
2. Take a per-account lock so decisions happen one at a time.
3. Look up the open session's `Acct-Session-Id`.
4. Send an authenticated Disconnect-Request (RFC 5176, router `/radius incoming set accept=yes`, UDP 3799) only through the tunnel.
5. Wait for Disconnect-ACK, then accept the new login. On a timeout or NAK, refuse it (fail closed).
6. Tidy up stale sessions afterwards.

Bandwidth sharing and policies stay on MikroTik: queues/PCQ based on measured rates. There is no WAN load balancing, since each site has a single uplink.

## Data, backup, restore, retention, upgrades

| Path (under `var/`, gitignored, `0700`) | Contents | Sensitivity |
|---|---|---|
| `control/hubs.db` | sites, admins (scrypt hashes), web sessions (token hashes), audit, settings | medium |
| `sites/<id>/secret` | RADIUS shared secret | **high** |
| `sites/<id>/db/radius.db` | users **with readable passwords** (CHAP), accounting, login results | **high** |
| `sites/<id>/raddb`, `raddb.lkg` | rendered config (contains the secret) | high |
| `sites/<id>/routeros/*.rsc` | router script (contains the secret) | high |
| `compose.yml` | rendered Compose file | low |

- **Backup:** `./hubs backup` takes consistent online SQLite snapshots plus the secrets and writes a `0600` tar to `var/backups/`. Encrypt it before it leaves the host, for example `age -r <pubkey> -o hubs.tar.age hubs.tar` or `gpg -c`. Nightly cron: `15 2 * * * cd /opt/stacks/radiushubs/hubs && ./hubs backup && ./hubs prune`. Add `var/backups` to an off-site copy. At the moment nothing on this server is copied off-site.
- **Restore:**
  1. `docker compose -f var/compose.yml down` (never use `-v`).
  2. `tar xf hubs-….tar` and copy `hubs/control` and `hubs/sites/*/{db,secret}` into `var/`.
  3. `./hubs apply` re-renders config from the restored state, then `./hubs up && ./hubs vpn-link apply`.
- **Retention:** `./hubs prune` keeps login results for 90 days and closed accounting for 400 days, and records the run in the audit log. Container logs rotate through Docker (`json-file`, 10 MB × 3 per container).
- **Audit:** every admin change (CLI and web) records time, actor, site and action. It never records passwords, secrets or packet contents.
- **Upgrades:**
  1. Bump the pinned digest in `radius/Dockerfile`.
  2. Bump `radius_image` with `./hubs config set radius_image=hubs-radius:3.2.x-1`.
  3. `docker build` the image.
  4. `./hubs apply`, which validates the config with the new image before restarting.
  5. Rerun `tests/integration.sh`, then roll back with `./hubs rollback <site>` if needed.
  The admin app follows the same steps with `admin_image`.

## Routing prerequisites and other VPN layouts

**wg-easy in a container (this server, the supported mode).** No host IP aliases are needed and none are created. `./hubs vpn-link apply`:

1. Attaches `wg-easy` to `hubs-radius` at `172.31.250.2` with `--gw-priority -1`. This is a live network attach, with no restart. Without the low priority, Docker can move wg-easy's default route onto the hubs network and break full-tunnel VPN clients; `./hubs status` checks for that.
2. Adds the chains `HUBS-DNAT` (nat), `HUBS-IN` and `HUBS-OUT` (filter) inside wg-easy's network namespace.
3. Adds a NAT exemption so wg-easy's `MASQUERADE` never applies to traffic into the hubs network.

Inside each RADIUS container, the entrypoint adds one route: `<NAS>/32 via 172.31.250.2`. Review the exact commands with `./hubs vpn-link print`.

**These rules are not persistent:**

- **wg-easy restarts:** the rules are lost and RADIUS stops answering. `./hubs status` reports it; run `./hubs vpn-link apply` again. A cron entry makes this automatic: `*/2 * * * * cd /opt/stacks/radiushubs/hubs && ./hubs vpn-link apply --quiet`.
- **wg-easy is recreated with compose:** the network attachment is lost too. To make it permanent, add to `insider/wg-easy/docker-compose.yml`:

```yaml
    networks:
      wg-ui: {}
      hubs-radius: {ipv4_address: 172.31.250.2, gw_priority: -1}   # never the default route
networks:
  hubs-radius: {external: true}
```

**Undo:**

```bash
docker exec wg-easy sh -c 'iptables -t nat -D PREROUTING -j HUBS-DNAT; iptables -t nat -D POSTROUTING -d 172.31.250.0/24 -j ACCEPT; iptables -D FORWARD -d 172.31.250.0/24 -j HUBS-IN; iptables -D FORWARD -s 172.31.250.0/24 -j HUBS-OUT'
docker network disconnect hubs-radius wg-easy
```

The wg-easy server-side peers keep their `/32` AllowedIPs, which Hubs checks. Peers stay able to reach each other exactly as before; Hubs changes nothing there.

**WireGuard on the host (`mode=host`, documented, not tested here).** Set `./hubs setup --set mode=host`. Each container then publishes `ALIAS:1812-1813/udp` on the host. Add the aliases yourself, as root:

```bash
ip addr add 10.8.0.101/32 dev wg0            # one per site; persist in /etc/wireguard/wg0.conf as
# PostUp = ip addr add 10.8.0.101/32 dev %i   (undo: ip addr del 10.8.0.101/32 dev wg0, remove the line)
```

Docker's DNAT for published ports keeps the source IP. Make sure no server-side peer's AllowedIPs covers the aliases.

**VPN on a separate host.** Hubs can't see the peers there, so use `--skip-peer-check`. You need a routed path for `10.8.0.0/24` to the Docker host that does not NAT the source, plus an equivalent of the vpn-link rules at the VPN host. That isn't supported out of the box.

**Router side:** the WG interface address (for example `10.8.0.13/24`) already gives a connected route to `10.8.0.101`. If the router uses a `/32` interface address, add `/ip route add dst-address=10.8.0.101/32 gateway=wireguard1`. Never add `0.0.0.0/0`, `::/0` or LAN routes.

## Troubleshooting

| Symptom | Check | Usual cause / fix |
|---|---|---|
| **No handshake** | wg-easy UI "last handshake"; router `/interface wireguard peers print` | wrong endpoint/port (UDP 5001), router clock, keys. Hubs can't work until this is fixed |
| **Ping works, RADIUS times out** | `./hubs status` → vpn-link; router `/radius monitor` | vpn-link rules missing after a wg-easy restart → `./hubs vpn-link apply`. Wrong `src-address` on the router row (must be the NAS IP). Secret mismatch (FreeRADIUS drops silently) |
| **Ping fails, handshake OK** | `ping 10.8.0.13` from the wg-easy container | router firewall input drops ICMP from wg, or wrong allowed-address on the router peer. RADIUS may still work: test with a pilot login |
| **Timeout** (`/radius monitor` timeouts rise) | `docker logs hubs_radius_<site>`; `./hubs status` | container down (`./hubs up`), wrong RADIUS address, router not the registered NAS IP (no answer by design), RouterOS without Message-Authenticator (7.15+ sends it) |
| **Access-Reject** | `docker logs hubs_radius_<site>` shows `Login incorrect` / `Invalid user`, or "already logged in" | wrong password, user disabled or missing at **this** site, or an open session (one device per account) → `./hubs sessions <site>`, `--close-stale` |
| **No accounting** | `./hubs status` last acct; `./hubs sessions <site> --all` | HotSpot profile `radius-accounting=yes` missing; accounting port not 1813; interim not set |
| Website 502 | `docker ps` hubs_admin healthy? | after recreating hubs_admin: `docker exec nginx_proxy_manager nginx -s reload` |
| Config change refused | `./hubs apply` output | FreeRADIUS validation failed; the live config is unchanged. `./hubs rollback <site>` restores the last known good |

## Tests

```bash
tests/integration.sh             # ~2 min; own "hubstest" networks/containers only, no published ports
tests/integration.sh cleanup
```

The suite simulates wg-easy with a container that applies the same `vpn-link` rules, plus two site routers and a rogue peer. It checks:

- PAP and HTTP-CHAP accept; wrong password, unknown user and disabled user rejected.
- The same username works independently at two sites.
- Requests from the wrong router, with the wrong secret, from a rogue peer, sent directly to a container, or without Message-Authenticator get no answer.
- Accounting Start, Interim and Stop are stored with the real NAS source IP and stay inside their own site.
- A second device is refused while a session is open.
- CSV dry-run and all-or-nothing import, reset and disable.
- No passwords or secrets in logs, login records or the audit log.
- Web: cookie flags, CSRF, site scoping (404s across sites), lockout, the one-time password view.
- RADIUS keeps answering while the admin app is stopped.

**Needs the real router and an onsite tester; not run here:**

- WireGuard handshake from each site.
- HotSpot HTTP-CHAP/HTTPS login on a phone.
- RouterOS script syntax on RouterOS 7.25.2.
- Accounting from the real router.
- `shared-users`/`Mikrotik-Group` mapping on the router.
- WinBox from 10.8.0.4.
- Browsing through the local WAN while the tunnel is up.
