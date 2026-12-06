"""`./hubs` command line. Run `./hubs --help`."""
from __future__ import annotations

import argparse
import contextlib
import getpass
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import core, ops, routeros
from .core import HubsError

ACTOR = f"cli:{os.environ.get('SUDO_USER') or getpass.getuser()}"


def out(msg=""):
    print(msg, flush=True)


def run(cmd, check=True, capture=True, input=None):
    p = subprocess.run(cmd, text=True, capture_output=capture, input=input)
    if check and p.returncode != 0:
        raise HubsError(f"command failed ({p.returncode}): {' '.join(cmd[:4])} ...\n{(p.stderr or p.stdout or '').strip()[-800:]}")
    return p


def docker_ok():
    if not shutil.which("docker"):
        raise HubsError("docker not found")
    run(["docker", "compose", "version"])


def compose(*args, capture=True):
    return run(["docker", "compose", "-f", str(core.VAR / "compose.yml"), "--project-directory", str(core.VAR), *args], capture=capture)


# --------------------------------------------------------------------------- VPN helpers

def wg_peers(cfg) -> set[str] | None:
    """Peer addresses from the VPN container, or None if that cannot be read."""
    if cfg["mode"] != "wg-easy":
        return None
    p = run(["docker", "exec", cfg["vpn_container"], "wg", "show", cfg["vpn_iface"], "allowed-ips"], check=False)
    if p.returncode != 0:
        raise HubsError(f"cannot read WireGuard peers from container '{cfg['vpn_container']}': {p.stderr.strip()}\n"
                        "Is wg-easy running? For a VPN on another host use --skip-peer-check and see README 'Routing prerequisites'.")
    peers = set()
    for line in p.stdout.splitlines():
        for tok in line.split()[1:]:
            net = ipaddress.ip_network(tok, strict=False)
            if net.prefixlen == 32:
                peers.add(str(net.network_address))
            elif net.prefixlen < 24:
                raise HubsError(f"a server-side peer has AllowedIPs {tok}; that would swallow the RADIUS aliases")
    return peers


def ensure_network(cfg):
    p = run(["docker", "network", "inspect", cfg["net_name"], "--format", "{{range .IPAM.Config}}{{.Subnet}}{{end}}"], check=False)
    if p.returncode == 0:
        if p.stdout.strip() != cfg["net_subnet"]:
            raise HubsError(f"network {cfg['net_name']} exists with subnet {p.stdout.strip()}, expected {cfg['net_subnet']}")
        return False
    # Refuse a subnet that overlaps an existing docker network or host route.
    want = ipaddress.ip_network(cfg["net_subnet"])
    for n in run(["docker", "network", "ls", "-q"]).stdout.split():
        sub = run(["docker", "network", "inspect", n, "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}"]).stdout.split()
        for s in sub:
            if ":" not in s and ipaddress.ip_network(s).overlaps(want):
                raise HubsError(f"subnet {want} overlaps docker network {n} ({s}); set net_subnet with `./hubs config set`")
    gw = str(next(want.hosts()))
    run(["docker", "network", "create", "--driver", "bridge", "--subnet", str(want), "--gateway", gw,
         "--label", "insider.hubs=radius", cfg["net_name"]])
    return True


def vpn_link(con, apply: bool) -> list[str]:
    """Check (and with apply=True, create) the path wg-easy -> hubs network. Returns problems."""
    cfg = core.settings(con)
    problems = []
    if cfg["mode"] != "wg-easy":
        return ["mode is not wg-easy: see README 'Host WireGuard mode' for alias setup"]
    vc = cfg["vpn_container"]
    p = run(["docker", "inspect", vc, "--format",
             "{{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}"], check=False)
    if p.returncode != 0:
        return [f"VPN container '{vc}' not found"]
    nets = dict(kv.split("=", 1) for kv in p.stdout.split())
    if nets.get(cfg["net_name"]) != cfg["vpn_gw_ip"]:
        if not apply:
            problems.append(f"{vc} is not attached to {cfg['net_name']} at {cfg['vpn_gw_ip']}")
        else:
            if cfg["net_name"] in nets:
                raise HubsError(f"{vc} is on {cfg['net_name']} with a different IP ({nets[cfg['net_name']]}); fix by hand")
            ensure_network(cfg)
            # Lowest gw-priority: the hubs network must never become wg-easy's default route.
            run(["docker", "network", "connect", "--gw-priority", "-1", "--ip", cfg["vpn_gw_ip"], cfg["net_name"], vc])
    dr = "\n".join(l for l in run(["docker", "exec", vc, "ip", "route"], check=False).stdout.splitlines()
                   if l.startswith("default"))
    gw_net = str(__import__("ipaddress").ip_network(cfg["net_subnet"]).network_address).rsplit(".", 1)[0] + "."
    if gw_net in dr:
        problems.append(f"{vc} default route goes via the hubs network ({dr.strip()}); "
                        f"reconnect with: docker network disconnect {cfg['net_name']} {vc} && ./hubs vpn-link apply")
    cmds, hooks = core.vpn_rules(con)
    if apply:
        for c in cmds:
            r = run(["docker", "exec", vc, *c], check=False)
            if r.returncode != 0 and "-N" not in c:
                raise HubsError(f"iptables in {vc} failed: {' '.join(c)}\n{r.stderr.strip()}")
    for h in hooks:
        table = h[:2] if h[0] == "-t" else []
        chain, rule = (h[2], h[3:]) if table else (h[0], h[1:])
        chk = run(["docker", "exec", vc, "iptables", *table, "-C", chain, *rule], check=False)
        if chk.returncode != 0:
            if apply:
                run(["docker", "exec", vc, "iptables", *table, "-I", chain, "1", *rule])
            else:
                problems.append(f"missing hook in {vc}: iptables {' '.join(table)} {chain} {' '.join(rule)}")
    if not apply:
        r = run(["docker", "exec", vc, "iptables", "-t", "nat", "-S", "HUBS-DNAT"], check=False)
        have = r.stdout.count("-j DNAT")
        want = len(core.sites(con))
        if have != want:
            problems.append(f"{vc}: {have} DNAT rules present, {want} expected (run `./hubs vpn-link apply`)")
    return problems


# --------------------------------------------------------------------------- render / check / apply

def raddb_check(site_id: str, raddb: Path, cfg) -> None:
    """Validate config with FreeRADIUS itself in a throwaway container (no network)."""
    p = run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID",
             "--cap-add", "CHOWN", "--read-only", "--tmpfs", "/tmp",
             "-v", f"{raddb}:/etc/freeradius:ro", "-v", f"{core.site_dir(site_id) / 'db'}:/data",
             cfg["radius_image"], "check"], check=False)
    if p.returncode != 0:
        tail = "\n".join(l for l in (p.stdout + p.stderr).splitlines() if "secret" not in l.lower())[-1500:]
        raise HubsError(f"site {site_id}: FreeRADIUS rejected the new config; live config unchanged.\n{tail}")


def render_all(con, check=True) -> list[str]:
    """Render config for every site to raddb.new, validate, then swap in. Returns changed sites."""
    cfg = core.settings(con)
    changed = []
    for s in core.sites(con):
        d = core.site_dir(s["id"])
        new, live, lkg = d / "raddb.new", d / "raddb", d / "raddb.lkg"
        core.render_raddb(s, new)
        if live.exists() and _same_tree(new, live):
            shutil.rmtree(new)
        else:
            if check:
                raddb_check(s["id"], new, cfg)
            if lkg.exists():
                shutil.rmtree(lkg)
            if live.exists():
                live.rename(lkg)
            new.rename(live)
            changed.append(s["id"])
        rdir = core.private_dir(d / "routeros")
        core.write_private(rdir / f"{s['id']}.rsc", routeros.render(s, cfg, core.read_secret(s["id"])))
    core.write_private(core.VAR / "compose.yml", core.render_compose(con), 0o600)
    return changed


def _same_tree(a: Path, b: Path) -> bool:
    fa = sorted(p.relative_to(a) for p in a.rglob("*") if p.is_file())
    fb = sorted(p.relative_to(b) for p in b.rglob("*") if p.is_file())
    return fa == fb and all((a / f).read_bytes() == (b / f).read_bytes() for f in fa)


# --------------------------------------------------------------------------- commands

def cmd_setup(a):
    docker_ok()
    with core.config_lock():
        con = core.control(create=True)
        if a.set:
            _apply_settings(con, a.set)
        cfg = core.settings(con)
        spec = json.loads(Path(a.config).read_text()) if a.config else _guided(con, cfg)
        if spec.get("settings"):
            _apply_settings(con, [f"{k}={v}" for k, v in spec["settings"].items()])
            cfg = core.settings(con)
        peers = None if a.skip_peer_check else wg_peers(cfg)
        for site in spec.get("sites", []):
            sid = site["id"]
            ex = con.execute("SELECT * FROM sites WHERE id=?", (sid,)).fetchone()
            if ex:
                if (ex["nas_ip"], ex["radius_alias"]) != (site["nas_ip"], site["radius_alias"]):
                    raise HubsError(f"site {sid}: already exists with nas_ip={ex['nas_ip']} alias={ex['radius_alias']}; "
                                    "setup never overwrites. Use `./hubs site set` for an explicit change.")
                out(f"  = site {sid} already set up (kept id, users, secret)")
                continue
            try:
                core.site_add(con, site_id=sid, name=site.get("name", sid), nas_ip=site["nas_ip"],
                              alias=site["radius_alias"], tenant=site.get("tenant"), peers=peers, actor=ACTOR,
                              hotspot_profile=site.get("hotspot_profile", "hsprof1"),
                              user_profile=site.get("user_profile", "hubs-1dev"),
                              wg_iface=site.get("wg_iface", "wireguard1"),
                              admin_peers=",".join(site.get("admin_peers", [])))
            except (HubsError, KeyError) as e:
                raise HubsError(f"site {sid}: {e}\nSites before it are saved; fix the input and re-run the same command to resume.")
            out(f"  + site {sid}: NAS {site['nas_ip']} -> RADIUS {site['radius_alias']} (secret generated, not shown)")
        if cfg["mode"] == "wg-easy":
            ensure_network(cfg)
        _build(cfg, only="radius")
        changed = render_all(con)
        out(f"Rendered and validated config for: {', '.join(changed) or 'no changes'}")
        out(f"State: {core.VAR}   Next: ./hubs up   then ./hubs vpn-link apply   then ./hubs status")


def _guided(con, cfg):
    out("Hubs guided setup: up to three sites. Enter blank site id to finish.")
    peers = wg_peers(cfg) if cfg["mode"] == "wg-easy" else None
    if peers is not None:
        out(f"WireGuard peers currently assigned in {cfg['vpn_container']}: {', '.join(sorted(peers, key=ipaddress.ip_address))}")
    sites, base = [], 101
    for i in range(3):
        sid = input(f"Site {i + 1} id (e.g. am-electrical): ").strip()
        if not sid:
            break
        name = input("  Display name: ").strip() or sid
        nas = input("  Router WireGuard IP (NAS, e.g. 10.8.0.13): ").strip()
        alias = input(f"  RADIUS alias [10.8.0.{base + i}]: ").strip() or f"10.8.0.{base + i}"
        hp = input("  Existing HotSpot server profile name [hsprof1]: ").strip() or "hsprof1"
        adm = input("  Admin peer IPs allowed to WinBox, comma separated [blank]: ").strip()
        sites.append({"id": sid, "name": name, "nas_ip": nas, "radius_alias": alias, "hotspot_profile": hp,
                      "admin_peers": [x.strip() for x in adm.split(",") if x.strip()]})
    return {"sites": sites}


def _apply_settings(con, pairs):
    with core.tx(con):
        for kv in pairs:
            k, _, v = kv.partition("=")
            if k not in core.DEFAULT_SETTINGS:
                raise HubsError(f"unknown setting {k!r}; known: {', '.join(core.DEFAULT_SETTINGS)}")
            if core.settings(con).get(k) == v:
                continue  # unchanged: repeat runs stay safe
            if core.sites(con) and k in ("net_subnet", "vpn_gw_ip", "vpn_cidr", "net_name", "project"):
                raise HubsError(f"{k} cannot change after sites exist")
            con.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
            core.audit(con, ACTOR, "settings.set", None, f"{k}={v}")


def _build(cfg, only):
    have = run(["docker", "image", "inspect", cfg[f"{only}_image"]], check=False).returncode == 0
    if have:
        return
    out(f"Building {cfg[f'{only}_image']} (one image at a time) ...")
    ctx = core.HUBS_DIR / "radius" if only == "radius" else core.HUBS_DIR
    args = ["docker", "build", "-t", cfg[f"{only}_image"]]
    if only == "radius":
        args += ["--build-arg", f"HUBS_UID={cfg['uid']}", "--build-arg", f"HUBS_GID={cfg['uid']}"]
    else:
        args += ["-f", str(core.HUBS_DIR / "admin" / "Dockerfile")]
    run(args + [str(ctx)], capture=False)


def cmd_up(a):
    docker_ok()
    con = core.control()
    cfg = core.settings(con)
    with core.config_lock():
        render_all(con)
    svcs = [f"radius-{s['id']}" for s in core.sites(con)] if not a.service else a.service
    if a.with_admin:
        _build(cfg, "admin")
        svcs.append("admin")
    compose("up", "-d", "--no-build", *svcs, capture=False)
    if cfg["mode"] == "wg-easy":
        out("Reminder: `./hubs vpn-link apply` must run after wg-easy (re)starts. `./hubs status` checks it.")


def cmd_apply(a):
    """Re-render one/all sites, validate, restart only changed RADIUS containers. Last known good kept."""
    docker_ok()
    con = core.control()
    with core.config_lock():
        changed = render_all(con)
    for sid in changed:
        if a.site and sid != a.site:
            continue
        r = compose("up", "-d", "--no-build", "--force-recreate", f"radius-{sid}", capture=True)
        out(f"  restarted radius-{sid}")
    if not changed:
        out("No config changes. (User changes never need a restart: they are read live from SQLite.)")


def cmd_rollback(a):
    con = core.control()
    core.get_site(con, a.site)
    d = core.site_dir(a.site)
    if not (d / "raddb.lkg").exists():
        raise HubsError(f"site {a.site}: no last-known-good config to roll back to")
    with core.config_lock():
        bad = d / "raddb.bad"
        if bad.exists():
            shutil.rmtree(bad)
        (d / "raddb").rename(bad)
        (d / "raddb.lkg").rename(d / "raddb")
    compose("up", "-d", "--no-build", "--force-recreate", f"radius-{a.site}")
    with core.tx(con):
        core.audit(con, ACTOR, "site.rollback", a.site)
    out(f"site {a.site}: restored last-known-good config (previous kept in raddb.bad)")


def cmd_site(a):
    con = core.control()
    if a.action == "list":
        for s in core.sites(con):
            out(f"{s['id']:<20} {s['name']:<24} NAS {s['nas_ip']:<15} RADIUS {s['radius_alias']:<15} container {s['container_ip']}")
        for r in core.site_requests(con):
            out(f"{r['site_id']:<20} {r['name']:<24} NAS {r['nas_ip']:<15} RADIUS {r['radius_alias']:<15} {r['status'].upper()} {r['error']}")
        return
    if a.action == "add":
        cfg = core.settings(con)
        peers = None if a.skip_peer_check else wg_peers(cfg)
        with core.config_lock():
            core.site_add(con, site_id=a.site, name=a.name or a.site, nas_ip=a.nas_ip, alias=a.alias, tenant=a.tenant, slug=a.slug, tenant_name=a.tenant_name,
                          peers=peers, actor=ACTOR, hotspot_profile=a.hotspot_profile, admin_peers=a.admin_peers or "")
            render_all(con)
        out(f"site {a.site} added. Start it: ./hubs up radius-{a.site} && ./hubs vpn-link apply")
        return
    if a.action == "set":
        s = core.get_site(con, a.site)
        cfg = core.settings(con)
        fields = {k: v for k, v in (("nas_ip", a.nas_ip), ("radius_alias", a.alias), ("name", a.name),
                                    ("hotspot_profile", a.hotspot_profile), ("admin_peers", a.admin_peers)) if v is not None}
        if not fields:
            raise HubsError("nothing to change")
        peers = None if a.skip_peer_check else wg_peers(cfg)
        core.validate_site_fields(con, site_id=s["id"], nas_ip=fields.get("nas_ip", s["nas_ip"]),
                                  alias=fields.get("radius_alias", s["radius_alias"]), cfg=cfg, peers=peers, existing_id=s["id"])
        with core.config_lock(), core.tx(con):
            for k, v in fields.items():
                con.execute(f"UPDATE sites SET {k}=?, updated_at=? WHERE id=?", (v, core.now(), s["id"]))
            core.audit(con, ACTOR, "site.set", s["id"], ", ".join(f"{k}={v}" for k, v in fields.items()))
        out(f"site {a.site} updated. Activate: ./hubs apply {a.site} && ./hubs vpn-link apply")
        return
    if a.action == "rotate-secret":
        core.get_site(con, a.site)
        core.write_private(core.site_dir(a.site) / "secret", core.gen_secret())
        with core.tx(con):
            core.audit(con, ACTOR, "site.rotate-secret", a.site)
        out(f"New secret stored (not shown). Run ./hubs apply {a.site}, then update the router with ./hubs routeros {a.site}.")


def cmd_user(a):
    con = core.control()
    core.get_site(con, a.site)
    if a.action == "list":
        rows = core.user_list(a.site)
        out(f"{'USERNAME':<24} {'STATUS':<9} {'ONLINE':<6} {'LAST LOGIN':<20} NOTE")
        for r in rows:
            out(f"{r['username']:<24} {r['status']:<9} {r['online']:<6} {str(r['last_ok'] or '-'):<20} {r['note']}")
        out(f"{len(rows)} user(s) at {a.site}. Passwords are never listed.")
        return
    if a.username:
        a.username = core.canonical_username(a.username)
    if a.action == "plan":
        core.user_set_plan(a.site, a.username, a.plan or "")
        with core.tx(con):
            core.audit(con, ACTOR, "user.plan", a.site, f"user={a.username} plan={a.plan}")
        out(f"{a.username} at {a.site} is now on plan {a.plan} (from the next login)")
        return
    if a.action in ("add", "reset"):
        pw = None
        if a.password_stdin:
            pw = sys.stdin.readline().rstrip("\n")
        if a.action == "add":
            pw = core.user_add(a.site, a.username, pw, a.note or "", a.plan or core.STANDARD_PLAN)
        else:
            pw = core.user_reset(a.site, a.username, pw)
        with core.tx(con):
            core.audit(con, ACTOR, f"user.{a.action}", a.site, f"user={a.username}")
        if a.password_stdin:
            out(f"{a.action}: {a.username} at {a.site} (password from stdin, not shown)")
        elif a.password_file:
            core.write_private(Path(a.password_file), f"{a.site},{a.username},{pw}\n")
            out(f"{a.action}: {a.username} at {a.site}; password written to {a.password_file} (0600). Delete after handing over.")
        else:
            out(f"{a.action}: {a.username} at {a.site}")
            if sys.stdout.isatty():
                out(f"  password (shown once, not stored in logs): {pw}")
            else:
                out("  password not printed (stdout is not a terminal); use --password-file or `user reset` interactively")
        return
    if a.action in ("disable", "revoke", "enable"):
        st = "active" if a.action == "enable" else "disabled"
        core.user_set_status(a.site, a.username, st)
        n = ops.request_kick(a.site, a.username, ACTOR) if st == "disabled" else 0
        with core.tx(con):
            core.audit(con, ACTOR, f"user.{a.action}", a.site, f"user={a.username}" + (f" sessions={n}" if n else ""))
        if n:
            send_kicks(con, core.settings(con))
        out(f"{a.username} at {a.site}: {st}" + (f"; {n} open session(s) disconnected" if n else ""))
        return
    if a.action == "delete":
        core.user_delete(a.site, a.username)
        with core.tx(con):
            core.audit(con, ACTOR, "user.delete", a.site, f"user={a.username}")
        out(f"{a.username} deleted from {a.site} (accounting history kept)")


def cmd_import(a):
    con = core.control()
    core.get_site(con, a.site)
    text = Path(a.csv).read_text(encoding="utf-8-sig")
    rows = core.parse_import_csv(a.site, text)
    gen = sum(1 for r in rows if r["action"] == "add" and not r["password"] and not core.is_device(r["username"]))
    adds = sum(1 for r in rows if r["action"] == "add")
    out(f"{len(rows)} valid row(s) for site {a.site}: {adds} new, {len(rows) - adds} update(s), {gen} password(s) to generate.")
    if a.dry_run:
        out("Dry run: nothing written.")
        return
    if gen and not a.passwords_out:
        raise HubsError("rows without a password need --passwords-out FILE (0600) to receive generated passwords once")
    generated = core.import_users(a.site, rows)
    if generated:
        core.write_private(Path(a.passwords_out), "site,username,password\n" + "".join(f"{a.site},{u},{p}\n" for u, p in generated))
        out(f"Generated passwords written to {a.passwords_out} (0600). Hand over privately, then delete it.")
    with core.tx(con):
        core.audit(con, ACTOR, "user.import", a.site, f"rows={len(rows)} generated={len(generated)}")
    out(f"Imported {len(rows)} user(s) into {a.site}.")


def cmd_admin(a):
    con = core.control()
    if a.action == "list":
        for r in con.execute("SELECT username, role, sites, disabled FROM admins ORDER BY username"):
            out(f"{r['username']:<20} {r['role']:<9} sites={r['sites'] or '*'} {'DISABLED' if r['disabled'] else ''}")
        return
    if not core.ADMIN_RE.match(a.username or ""):
        raise HubsError("admin username: 3-32 of a-z 0-9 . _ -")
    a.role_set = a.role
    if a.action == "add":
        a.role = a.role or "site"
        if a.role == "site":
            if not a.sites:
                raise HubsError("site admins need --sites id1,id2")
            for sid in a.sites.split(","):
                core.get_site(con, sid)
        pw = _read_new_password(a)
        with core.tx(con):
            if con.execute("SELECT 1 FROM admins WHERE username=?", (a.username,)).fetchone():
                raise HubsError(f"admin {a.username} exists (use `admin passwd`)")
            con.execute("INSERT INTO admins(username,pw_hash,role,sites,created_at) VALUES(?,?,?,?,?)",
                        (a.username, core.hash_admin_password(pw), a.role, a.sites or "", core.now()))
            core.audit(con, ACTOR, "admin.add", None, f"admin={a.username} role={a.role} sites={a.sites or '*'}")
        out(f"admin {a.username} ({a.role}) created")
    elif a.action == "passwd":
        pw = _read_new_password(a)
        with core.tx(con):
            if con.execute("UPDATE admins SET pw_hash=?, failed=0, locked_until=0 WHERE username=?",
                           (core.hash_admin_password(pw), a.username)).rowcount != 1:
                raise HubsError(f"no admin {a.username}")
            con.execute("DELETE FROM admin_sessions WHERE username=?", (a.username,))
            core.audit(con, ACTOR, "admin.passwd", None, f"admin={a.username}")
        out("password changed; existing sessions signed out")
    elif a.action in ("disable", "enable"):
        core.admin_set_disabled(con, a.username, a.action == "disable", ACTOR)
        out(f"admin {a.username} {a.action}d")
    elif a.action == "set":
        cur = con.execute("SELECT role, sites FROM admins WHERE username=?", (a.username,)).fetchone()
        if not cur:
            raise HubsError(f"no admin {a.username}")
        role = a.role_set or cur["role"]
        core.admin_update(con, a.username, role, a.sites if a.sites is not None else cur["sites"], ACTOR)
        out(f"admin {a.username}: role={role} sites={a.sites if a.sites is not None else cur['sites'] or '*'}")


def _read_new_password(a):
    if a.password_stdin:
        pw = sys.stdin.readline().rstrip("\n")
    else:
        pw = getpass.getpass("New admin password (min 12 chars): ")
        if getpass.getpass("Repeat: ") != pw:
            raise HubsError("passwords differ")
    if len(pw) < 12:
        raise HubsError("admin password must be at least 12 characters")
    return pw


def cmd_status(a):
    con = core.control()
    cfg = core.settings(con)
    out(f"Hubs state {core.VAR}   mode={cfg['mode']}   network={cfg['net_name']} {cfg['net_subnet']}")
    ps = run(["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={cfg['project']}",
              "--format", "{{.Names}}\t{{.Status}}"], check=False).stdout
    states = dict(l.split("\t", 1) for l in ps.splitlines() if "\t" in l)
    for s in core.sites(con):
        st = core.site_stats(s["id"])
        cname = f"{cfg['project']}_radius_{s['id'].replace('-', '_')}"
        out(f"\n[{s['id']}] {s['name']}  NAS {s['nas_ip']} -> {s['radius_alias']} -> {s['container_ip']}")
        out(f"  container : {states.get(cname, 'not created')}")
        out(f"  users     : {st['users']}   online: {st['online']}")
        out(f"  last auth : {st['last_auth'] or 'never'} {st['last_auth_result'] or ''}")
        out(f"  last acct : {st['last_acct'] or 'never'}")
    out(f"\nadmin UI  : {states.get(cfg['project'] + '_admin', 'not created')}")
    if cfg["mode"] == "wg-easy":
        probs = vpn_link(con, apply=False)
        out("vpn-link  : " + ("OK" if not probs else "PROBLEMS\n    " + "\n    ".join(probs)))
    pub = run(["ss", "-Huln"], check=False).stdout
    exposed = [l for l in pub.splitlines() if ":1812 " in l or ":1813 " in l]
    out("host 1812/1813 listeners: " + ("none (good)" if not exposed else "; ".join(exposed)))


def cmd_routeros(a):
    con = core.control()
    s = core.get_site(con, a.site)
    script = routeros.render(s, core.settings(con), core.read_secret(s["id"]))
    path = Path(a.out) if a.out else core.site_dir(s["id"]) / "routeros" / f"{s['id']}.rsc"
    core.write_private(path, script)
    with core.tx(con):
        core.audit(con, ACTOR, "routeros.render", s["id"], f"file={path}")
    out(f"RouterOS script for {s['id']} written to {path} (0600, contains the RADIUS secret).")
    if a.print:
        if not sys.stdout.isatty():
            raise HubsError("refusing to print the script (contains secret) to a non-terminal; open the file instead")
        out(script)


def cmd_vpnlink(a):
    con = core.control()
    cfg = core.settings(con)
    if a.action == "print":
        cmds, hooks = core.vpn_rules(con)
        out(f"# run inside the VPN container: docker exec {cfg['vpn_container']} <cmd>")
        out(f"docker network connect --gw-priority -1 --ip {cfg['vpn_gw_ip']} {cfg['net_name']} {cfg['vpn_container']}")
        for c in cmds:
            out(" ".join(c))
        for h in hooks:
            t = h[:2] if h[0] == "-t" else []
            rest = h[2:] if t else h
            out(" ".join(["iptables", *t, "-I", rest[0], "1", *rest[1:]]))
        return
    probs = vpn_link(con, apply=(a.action == "apply"))
    if a.action == "apply":
        with core.tx(con):
            core.audit(con, ACTOR, "vpn-link.apply")
        probs = vpn_link(con, apply=False)
    if probs:
        raise HubsError("vpn-link problems:\n  " + "\n  ".join(probs))
    if not a.quiet:
        out("vpn-link OK")


def cmd_sessions(a):
    con = core.control()
    core.get_site(con, a.site)
    if a.close_stale:
        n = core.close_stale(a.site, a.close_stale)
        with core.tx(con):
            core.audit(con, ACTOR, "sessions.close-stale", a.site, f"closed={n} older_than={a.close_stale}s")
        out(f"closed {n} stale session(s)")
        return
    for r in core.sessions(a.site, open_only=not a.all):
        out(json.dumps(r))


def cmd_backup(a):
    """Consistent online copy of every SQLite DB + secrets into one tar (0600). Encrypt before moving off-host."""
    import sqlite3, tarfile, tempfile
    con = core.control()
    dest = Path(a.out or core.VAR / "backups" / time.strftime("hubs-%Y%m%dT%H%M%SZ.tar", time.gmtime()))
    core.private_dir(dest.parent)
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)

        def snap(src, rel):
            (tdp / rel).parent.mkdir(parents=True, exist_ok=True)
            s = sqlite3.connect(src)
            d = sqlite3.connect(tdp / rel)
            s.backup(d)
            d.close(); s.close()

        snap(core.control_path(), "control/hubs.db")
        for s in core.sites(con):
            snap(core.site_dir(s["id"]) / "db" / "radius.db", f"sites/{s['id']}/db/radius.db")
            shutil.copy2(core.site_dir(s["id"]) / "secret", tdp / f"sites/{s['id']}/secret")
        fd = os.open(dest, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f, tarfile.open(fileobj=f, mode="w") as tar:
            def private(ti):
                ti.mode = 0o700 if ti.isdir() else 0o600
                return ti
            tar.add(td, arcname="hubs", filter=private)
    out(f"backup: {dest} (0600; contains user passwords and RADIUS secrets - encrypt before copying off-host)")


def cmd_prune(a):
    con = core.control()
    for s in core.sites(con):
        n1, n2 = core.prune(s["id"], a.postauth_days, a.acct_days)
        with core.tx(con):
            core.audit(con, ACTOR, "prune", s["id"], f"postauth={n1} acct={n2}")
        n3 = ops.prune_registrations(s["id"])
        out(f"{s['id']}: removed {n1} post-auth and {n2} closed accounting rows, {n3} old registration request(s)")


def cmd_r2(a):
    import getpass
    from . import r2
    if a.action == "set":
        cfg = r2.load()
        for k, label in (("account_id", "R2 account id"), ("bucket", "bucket name"), ("access_key", "access key id")):
            v = os.environ.get("HUBS_R2_" + k.upper()) or input(f"{label} [{cfg.get(k, '')}]: ").strip()
            cfg[k] = v or cfg.get(k, "")
        v = os.environ.get("HUBS_R2_SECRET_KEY") or getpass.getpass("secret access key (hidden, blank = keep): ")
        cfg["secret_key"] = v or cfg.get("secret_key", "")
        r2.save(cfg)
        out("saved (var/control/r2.json, mode 0600). Next: ./hubs r2 test")
    elif a.action == "test":
        out(r2.test())
    elif a.action == "lifecycle":
        r2.apply_lifecycle()
        out(f"bucket rule set: dnslog/ objects expire after {core.DNS_RETENTION_DAYS} days")
    else:
        r = r2.push_dnslog()
        out(f"uploaded {r['sent']} day file(s); {r['total']} on R2")


def _container_exists(name: str) -> bool:
    return run(["docker", "inspect", name], check=False).returncode == 0


def cmd_reconcile(a):
    """Server-side worker (cron, e.g. every 2 min). Activates sites requested in the website,
    re-applies the wg-easy forwarding rules, closes stale sessions. Safe to run any time."""
    con = core.control()
    cfg = core.settings(con)
    added = []
    for r in core.site_requests(con, ("pending",)):
        sid = r["site_id"]
        try:
            peers = None if cfg.get("peer_check", "1") == "0" else wg_peers(cfg)
            with core.config_lock():
                core.site_add(con, site_id=sid, name=r["name"], nas_ip=r["nas_ip"], alias=r["radius_alias"],
                              peers=peers, actor=f"reconcile (requested by {r['requested_by']})",
                              hotspot_profile=r["hotspot_profile"], wg_iface=r["wg_iface"], admin_peers=r["admin_peers"],
                              tenant=r["tenant_id"] or None, tenant_name=r["tenant_name"] or None, slug=r["tenant_slug"] or None)
            with core.tx(con):
                con.execute("UPDATE site_requests SET status='done', error='', updated_at=? WHERE id=?", (core.now(), r["id"]))
            added.append(sid)
        except HubsError as ex:
            with core.tx(con):
                con.execute("UPDATE site_requests SET status='failed', error=?, updated_at=? WHERE id=?",
                            (str(ex)[:400], core.now(), r["id"]))
                core.audit(con, "reconcile", "site.request-failed", sid, str(ex)[:200])
            print(f"hubs: site request {sid} failed: {ex}", file=sys.stderr)
    if added:
        with core.config_lock():
            render_all(con)
        compose("up", "-d", "--no-build", *[f"radius-{sid}" for sid in added])
        if _container_exists(f"{cfg['project']}_admin"):
            compose("up", "-d", "--no-build", "admin")  # new site DB mount
        out(f"activated: {', '.join(added)}")
    if cfg["mode"] == "wg-easy":
        try:
            vpn_link(con, apply=True)
            probs = vpn_link(con, apply=False)
            if probs:
                print("hubs: vpn-link problems: " + "; ".join(probs), file=sys.stderr)
        except HubsError as ex:
            print(f"hubs: vpn-link: {ex}", file=sys.stderr)
    for s in core.sites(con):
        try:
            n = ops.enforce_data_caps(s["id"])
            if n:
                core.audit(con, "reconcile", "data-cap.disconnect", s["id"], f"sessions={n}")
        except HubsError:
            pass
    send_kicks(con, cfg)
    if a.close_stale:
        for s in core.sites(con):
            with contextlib.suppress(HubsError):
                n = core.close_stale(s["id"], a.close_stale)
                if n:
                    with core.tx(con):
                        core.audit(con, "reconcile", "sessions.close-stale", s["id"], f"closed={n}")
    if not a.quiet and not added:
        out("reconcile: nothing to activate; vpn-link checked")


def send_kicks(con, cfg) -> None:
    """Send queued RADIUS Disconnect-Requests (from the website's Disconnect/Suspend) to each router."""
    for site in core.sites(con):
        sid = site["id"]
        try:
            kicks = ops.pending_kicks(sid)
        except HubsError:
            continue
        if not kicks:
            continue
        ctr = f"{cfg['project']}_radius_{sid.replace('-', '_')}"
        for k in kicks:
            attrs = [f'User-Name = "{k["typed"] or k["username"]}"']
            if k["acctsessionid"]:
                attrs.append(f'Acct-Session-Id = "{k["acctsessionid"]}"')
            if k["framedip"]:
                attrs.append(f"Framed-IP-Address = {k['framedip']}")
            r = run(["docker", "exec", "-i", "-u", str(cfg["uid"]), ctr, "radclient", "-r", "2", "-t", "3",
                     "-S", "/etc/freeradius/coa_secret", f"{site['nas_ip']}:3799", "disconnect"],
                    check=False, input=", ".join(attrs) + "\n")
            o = r.stdout + r.stderr
            result = ("ack" if "Disconnect-ACK" in o else "nak (router refused or session gone)" if "Disconnect-NAK" in o
                      else "no reply from router (check /radius incoming on the router)")
            ops.finish_kick(sid, k["id"], result)
            with core.tx(con):
                core.audit(con, "reconcile", "session.disconnect", sid, f"user={k['username']} by={k['requested_by']} result={result}")


def cmd_plan(a):
    core.get_site(core.control(), a.site)
    if a.action == "list":
        for p in ops.plan_list(a.site):
            out(f"{p['name']:<16} {p['label']:<24} {ops.plan_describe(p):<50} users={p['users']}")
        return
    if a.action == "set":
        name = ops.plan_save(a.site, a.name, a.label or a.name, a.rate or "", a.daily_minutes, a.validity_hours)
        out(f"plan {name} saved at {a.site} (applies at each user's next login)")
    elif a.action == "delete":
        ops.plan_delete(a.site, a.name)
        out(f"plan {a.name} deleted at {a.site}")
    con = core.control()
    with core.tx(con):
        core.audit(con, ACTOR, f"plan.{a.action}", a.site, f"plan={a.name}")


def cmd_voucher(a):
    con = core.control()
    core.get_site(con, a.site)
    if a.action == "make":
        batch, codes = ops.voucher_batch(a.site, a.plan, a.count, a.note or "")
        with core.tx(con):
            core.audit(con, ACTOR, "voucher.batch", a.site, f"batch={batch} plan={a.plan} count={len(codes)}")
        if a.out:
            core.write_private(Path(a.out), "code\n" + "".join(c + "\n" for c in codes))
            out(f"batch {batch}: {len(codes)} code(s) written to {a.out} (0600)")
        else:
            out(f"batch {batch}: {len(codes)} code(s); list with: ./hubs voucher show {a.site} {batch}")
    elif a.action == "list":
        for b in ops.voucher_batches(a.site):
            out(f"{b['batch']:<26} plan={b['plan']:<14} total={b['total']:<4} used={b['used']:<4} disabled={b['disabled']} {b['note']}")
    elif a.action == "show":
        for c in ops.voucher_codes(a.site, a.batch):
            out(f"{c['code']}  {c['status']:<8} {'used' if c['first_use'] else 'unused'}")


def cmd_online(a):
    core.get_site(core.control(), a.site)
    rows = ops.online(a.site)
    out(f"{'USER':<20} {'MAC':<18} {'IP':<15} {'PLAN':<12} {'TIME':>8} {'DOWN':>10} {'UP':>10}")
    for r in rows:
        out(f"{r['username']:<20} {r['mac']:<18} {r['ip']:<15} {r['plan']:<12} {ops.human_secs(r['seconds']):>8} "
            f"{ops.human_bytes(r['down_bytes']):>10} {ops.human_bytes(r['up_bytes']):>10}")
    out(f"{len(rows)} online at {a.site}")


def cmd_kick(a):
    con = core.control()
    core.get_site(con, a.site)
    n = ops.request_kick(a.site, a.username, ACTOR)
    with core.tx(con):
        core.audit(con, ACTOR, "session.disconnect-request", a.site, f"user={a.username} sessions={n}")
    if n:
        send_kicks(con, core.settings(con))
    out(f"{n} session(s) of {a.username} disconnected (see ./hubs audit for the router's answer)")


def cmd_report(a):
    core.get_site(core.control(), a.site)
    if a.csv:
        core.write_private(Path(a.csv), ops.sessions_csv(a.site, a.days, a.start or "", a.end or ""))
        out(f"sessions written to {a.csv}")
        return
    r = ops.usage_summary(a.site, a.days, a.start or "", a.end or "")
    t = r["totals"]
    out(f"{a.site}: {t['sessions']} sessions, {t['users']} users, {ops.human_secs(t['seconds'])} online, "
        f"down {ops.human_bytes(t['down_bytes'])}, up {ops.human_bytes(t['up_bytes'])}; online now {r['online']}")
    for d in r["daily"]:
        out(f"  {d['day']}  sessions={d['sessions']:<5} users={d['users']:<4} {ops.human_secs(d['seconds']):>9} {ops.human_bytes(d['bytes']):>10}")


def cmd_export(a):
    core.get_site(core.control(), a.site)
    core.write_private(Path(a.out), core.export_users_csv(a.site))
    out(f"users of {a.site} written to {a.out} (no passwords)")


def cmd_config(a):
    con = core.control()
    if a.action == "show":
        for k, v in core.settings(con).items():
            out(f"{k}={v}")
    else:
        _apply_settings(con, a.pairs)
        out("saved. Run ./hubs apply to re-render.")


def cmd_audit(a):
    con = core.control()
    for r in con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (a.limit,)):
        out(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(r['ts']))}Z {r['actor']:<18} {r['site'] or '-':<16} {r['action']:<22} {r['detail']}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hubs", description="Insider Hubs: per-site FreeRADIUS for MikroTik HotSpot")
    sp = ap.add_subparsers(dest="cmd", required=True)

    p = sp.add_parser("setup", help="create/extend state; guided (no args) or --config sites.json")
    p.add_argument("--config", help="non-interactive: JSON with {settings:{}, sites:[...]} (see sample/)")
    p.add_argument("--set", action="append", default=[], help="setting key=value before sites (e.g. mode=host)")
    p.add_argument("--skip-peer-check", action="store_true", help="do not verify NAS IPs against WireGuard peers")
    p.set_defaults(fn=cmd_setup)

    p = sp.add_parser("up", help="start RADIUS containers (and --with-admin the web UI)")
    p.add_argument("service", nargs="*")
    p.add_argument("--with-admin", action="store_true")
    p.set_defaults(fn=cmd_up)

    p = sp.add_parser("apply", help="re-render, validate, restart changed sites (keeps last-known-good)")
    p.add_argument("site", nargs="?")
    p.set_defaults(fn=cmd_apply)

    p = sp.add_parser("rollback", help="restore a site's last-known-good FreeRADIUS config")
    p.add_argument("site")
    p.set_defaults(fn=cmd_rollback)

    p = sp.add_parser("site", help="site list|add|set|rotate-secret")
    p.add_argument("action", choices=["list", "add", "set", "rotate-secret"])
    p.add_argument("site", nargs="?")
    p.add_argument("--name"); p.add_argument("--nas-ip"); p.add_argument("--alias"); p.add_argument("--tenant"); p.add_argument("--slug"); p.add_argument("--tenant-name")
    p.add_argument("--hotspot-profile", default=None); p.add_argument("--admin-peers")
    p.add_argument("--skip-peer-check", action="store_true")
    p.set_defaults(fn=cmd_site)

    p = sp.add_parser("user", help="user list|add|reset|disable|revoke|enable|delete SITE [USERNAME]")
    p.add_argument("action", choices=["list", "add", "reset", "disable", "revoke", "enable", "delete", "plan"])
    p.add_argument("site"); p.add_argument("username", nargs="?")
    p.add_argument("--note"); p.add_argument("--plan", help="plan for add / plan"); p.add_argument("--password-stdin", action="store_true")
    p.add_argument("--password-file", help="write the generated password once to this file (0600)")
    p.set_defaults(fn=cmd_user)

    p = sp.add_parser("import", help="import users from CSV (username,password,note) into one site")
    p.add_argument("site"); p.add_argument("csv")
    p.add_argument("--dry-run", action="store_true"); p.add_argument("--passwords-out")
    p.set_defaults(fn=cmd_import)

    p = sp.add_parser("plan", help="plans (speed, minutes/day, validity): list|set|delete SITE [NAME]")
    p.add_argument("action", choices=["list", "set", "delete"]); p.add_argument("site"); p.add_argument("name", nargs="?")
    p.add_argument("--label"); p.add_argument("--rate", help="upload/download, e.g. 512k/512k")
    p.add_argument("--daily-minutes", type=int, default=0); p.add_argument("--validity-hours", type=int, default=0)
    p.set_defaults(fn=cmd_plan)

    p = sp.add_parser("voucher", help="voucher codes: make|list|show SITE")
    p.add_argument("action", choices=["make", "list", "show"]); p.add_argument("site"); p.add_argument("batch", nargs="?")
    p.add_argument("--plan", default="standard"); p.add_argument("--count", type=int, default=10)
    p.add_argument("--note"); p.add_argument("--out", help="write codes to this file (0600)")
    p.set_defaults(fn=cmd_voucher)

    p = sp.add_parser("online", help="who is online at a site, with MAC/IP/usage")
    p.add_argument("site"); p.set_defaults(fn=cmd_online)

    p = sp.add_parser("kick", help="disconnect a user's open sessions now (RADIUS Disconnect to the router)")
    p.add_argument("site"); p.add_argument("username"); p.set_defaults(fn=cmd_kick)

    p = sp.add_parser("report", help="usage summary (or --csv FILE for all sessions) for a period")
    p.add_argument("site"); p.add_argument("--days", type=int, default=7)
    p.add_argument("--start"); p.add_argument("--end"); p.add_argument("--csv")
    p.set_defaults(fn=cmd_report)

    p = sp.add_parser("export", help="write all users of a site as an import template CSV (no passwords)")
    p.add_argument("site"); p.add_argument("out"); p.set_defaults(fn=cmd_export)

    p = sp.add_parser("admin", help="web admin accounts: list|add|passwd|disable|enable")
    p.add_argument("action", choices=["list", "add", "set", "passwd", "disable", "enable"])
    p.add_argument("username", nargs="?")
    p.add_argument("--role", choices=["platform", "site"], default=None); p.add_argument("--sites")
    p.add_argument("--password-stdin", action="store_true")
    p.set_defaults(fn=cmd_admin)

    p = sp.add_parser("status", help="containers, last auth/accounting, VPN link, exposure")
    p.set_defaults(fn=cmd_status)

    p = sp.add_parser("routeros", help="write the site's RouterOS .rsc script (0600)")
    p.add_argument("site"); p.add_argument("--out"); p.add_argument("--print", action="store_true")
    p.set_defaults(fn=cmd_routeros)

    p = sp.add_parser("vpn-link", help="check|apply|print the wg-easy -> RADIUS forwarding rules")
    p.add_argument("action", choices=["check", "apply", "print"]); p.add_argument("--quiet", action="store_true")
    p.set_defaults(fn=cmd_vpnlink)

    p = sp.add_parser("sessions", help="open sessions for a site (--all for history, --close-stale SECONDS)")
    p.add_argument("site"); p.add_argument("--all", action="store_true"); p.add_argument("--close-stale", type=int)
    p.set_defaults(fn=cmd_sessions)

    p = sp.add_parser("backup", help="consistent backup tar of DBs and secrets (0600)")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_backup)

    p = sp.add_parser("reconcile", help="cron worker: activate website site requests, re-apply vpn-link, close stale sessions")
    p.add_argument("--close-stale", type=int, default=900, help="seconds without accounting update (0 = off)")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(fn=cmd_reconcile)

    p = sp.add_parser("prune", help="retention: drop old post-auth (default 90d) and closed accounting (default 400d)")
    p.add_argument("--postauth-days", type=int, default=90); p.add_argument("--acct-days", type=int, default=400)
    p.set_defaults(fn=cmd_prune)

    p = sp.add_parser("r2", help="Cloudflare R2 off-server copies: set | test | lifecycle | push")
    p.add_argument("action", choices=["set", "test", "lifecycle", "push"])
    p.set_defaults(fn=cmd_r2)

    p = sp.add_parser("config", help="show | set key=value ...")
    p.add_argument("action", choices=["show", "set"]); p.add_argument("pairs", nargs="*")
    p.set_defaults(fn=cmd_config)

    p = sp.add_parser("audit", help="recent admin changes")
    p.add_argument("--limit", type=int, default=30)
    p.set_defaults(fn=cmd_audit)

    a = ap.parse_args(argv)
    if getattr(a, "cmd", None) in ("user",) and a.action != "list" and not a.username:
        ap.error("username required")
    if a.cmd == "site" and a.action != "list" and not a.site:
        ap.error("site id required")
    if a.cmd == "site" and a.action == "add" and not (a.nas_ip and a.alias):
        ap.error("site add needs --nas-ip and --alias")
    if a.cmd == "site" and a.action == "add" and a.hotspot_profile is None:
        a.hotspot_profile = "hsprof1"
    try:
        a.fn(a)
    except HubsError as e:
        print(f"hubs: error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0
