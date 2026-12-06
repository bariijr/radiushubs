#!/usr/bin/env bash
# Hubs end-to-end protocol test on Docker. Touches nothing outside its own
# "hubstest" containers/networks; no ports are published. Usage:
#   tests/integration.sh            run (keeps state in $HUBS_VAR for inspection)
#   tests/integration.sh cleanup    remove test containers/networks
# Topology (simulates production wg-easy):
#   hubstest-tun 10.98.0.0/24 : "WireGuard" side. vpnsim .1, nas1 .13, nas2 .14, rogue .50
#   hubstest-radius 172.31.251.0/24 : vpnsim .2, RADIUS containers .11+
#   vpnsim applies exactly the rules `./hubs vpn-link apply` puts into wg-easy.
set -uo pipefail
HUBS="$(cd "$(dirname "$0")/.." && pwd)"
export HUBS_VAR="${HUBS_VAR:-/tmp/hubs-integration/var}"
CFG="$(dirname "$HUBS_VAR")/sites.json"
IMG=hubs-radius:3.2.7-1
PASS=0; FAIL=0
ok()   { echo "PASS  $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL  $*"; FAIL=$((FAIL+1)); }
check(){ local name="$1"; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

cleanup() {
  docker rm -f hubstest_vpnsim hubstest_nas1 hubstest_nas2 hubstest_nas3 hubstest_rogue >/dev/null 2>&1
  [ -f "$HUBS_VAR/compose.yml" ] && docker compose -f "$HUBS_VAR/compose.yml" --project-directory "$HUBS_VAR" down >/dev/null 2>&1
  docker rm -f hubstest_radius_site_3 >/dev/null 2>&1
  docker network rm hubstest-tun hubstest-radius hubstest-admin >/dev/null 2>&1
  true
}
if [ "${1:-}" = cleanup ]; then cleanup; echo cleaned; exit 0; fi

mkdir -p "$(dirname "$HUBS_VAR")"
cat > "$CFG" <<'EOF'
{"settings":{"project":"hubstest","vpn_container":"hubstest_vpnsim","vpn_cidr":"10.98.0.0/24","net_name":"hubstest-radius",
  "net_subnet":"172.31.251.0/24","vpn_gw_ip":"172.31.251.2","vpn_iface":"eth0","admin_network":"hubstest-admin","peer_check":"0","admin_image":"hubs-admin:test"},
 "sites":[{"id":"am-electrical","name":"AM Electrical (test)","nas_ip":"10.98.0.13","radius_alias":"10.98.0.101","admin_peers":["10.98.0.4"]},
          {"id":"site-2","name":"Site 2 (test)","nas_ip":"10.98.0.14","radius_alias":"10.98.0.102"}]}
EOF

echo "== setup (twice: must be idempotent)"
"$HUBS/hubs" setup --config "$CFG" --skip-peer-check || { echo "setup failed"; exit 1; }
S1=$(sha256sum "$HUBS_VAR/sites/am-electrical/secret" | cut -c1-16)
"$HUBS/hubs" setup --config "$CFG" --skip-peer-check >/dev/null || bad "second setup run"
check "setup re-run keeps secret" test "$S1" = "$(sha256sum "$HUBS_VAR/sites/am-electrical/secret" | cut -c1-16)"
check "secret file is 0600" test "$(stat -c %a "$HUBS_VAR/sites/am-electrical/secret")" = 600
check "site DB is 0600" test "$(stat -c %a "$HUBS_VAR/sites/am-electrical/db/radius.db")" = 600

echo "== conflicting setup input is refused"
sed 's/"10.98.0.102"/"10.98.0.101"/' "$CFG" > "$CFG.dup"
check "duplicate alias / changed site rejected" bash -c "! '$HUBS/hubs' setup --config '$CFG.dup' --skip-peer-check >/dev/null 2>&1"

echo "== test network and simulated VPN"
docker network inspect hubstest-tun >/dev/null 2>&1 || docker network create --subnet 10.98.0.0/24 --gateway 10.98.0.254 hubstest-tun >/dev/null
docker network inspect hubstest-admin >/dev/null 2>&1 || docker network create hubstest-admin >/dev/null
docker rm -f hubstest_vpnsim >/dev/null 2>&1
docker run -d --name hubstest_vpnsim --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --sysctl net.ipv4.ip_forward=1 \
  --network hubstest-tun --ip 10.98.0.1 alpine:3.20 sh -c 'apk add -q --no-cache iptables >/dev/null && touch /ready && sleep infinity' >/dev/null
for i in $(seq 30); do docker exec hubstest_vpnsim test -f /ready 2>/dev/null && break; sleep 1; done
for n in nas1:10.98.0.13 nas2:10.98.0.14 nas3:10.98.0.15 rogue:10.98.0.50; do
  name=${n%%:*}; ip=${n#*:}
  docker rm -f hubstest_$name >/dev/null 2>&1
  docker run -d --name hubstest_$name --cap-drop ALL --cap-add NET_ADMIN --network hubstest-tun --ip "$ip" \
    -v "$HUBS_VAR/sites:/secrets:ro" --entrypoint sh $IMG -c 'sleep infinity' >/dev/null
  for r in 10.98.0.101 10.98.0.102 10.98.0.103 172.31.251.0/24; do docker exec hubstest_$name ip route add $r via 10.98.0.1; done
done

echo "== start RADIUS containers and the VPN link"
"$HUBS/hubs" up >/dev/null || bad "hubs up"
"$HUBS/hubs" vpn-link apply || bad "vpn-link apply"
check "vpn-link check clean" "$HUBS/hubs" vpn-link check --quiet
sleep 2

echo "== users (same username at both sites, different passwords)"
for u in pilot1 pilot2 guest-a guest-b guest1 02:AA:BB:CC:DD:01 02:AA:BB:CC:DD:03; do "$HUBS/hubs" user delete am-electrical $u >/dev/null 2>&1; done
python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"DELETE FROM radacct WHERE username IN ('guest1','pilot2') OR username IN ('bundle1','office1','allday1','dbundle1','dbundle2','mbundle1') OR username GLOB '[1-9]*'\"); c.commit()" "$HUBS_VAR/sites/am-electrical/db/radius.db" 2>/dev/null || true
rm -f "$HUBS_VAR"/sites/*/db/policy.json "$HUBS_VAR"/sites/*/db/dnslog.token
"$HUBS/hubs" user delete site-2 pilot1 >/dev/null 2>&1
"$HUBS/hubs" sessions am-electrical --close-stale 0 >/dev/null
P1=$(head -c 30 /dev/urandom | base64 | tr -dc a-z0-9 | head -c 10)x1
P2=$(head -c 30 /dev/urandom | base64 | tr -dc a-z0-9 | head -c 10)x2
echo "$P1" | "$HUBS/hubs" user add am-electrical pilot1 --password-stdin --note "fictional pilot" >/dev/null
echo "$P2" | "$HUBS/hubs" user add site-2 pilot1 --password-stdin >/dev/null
"$HUBS/hubs" user add am-electrical pilot2 --password-file "$(dirname "$HUBS_VAR")/pilot2.pw" >/dev/null
"$HUBS/hubs" user add am-electrical 02-aa-bb-cc-dd-01 --note "fictional office printer" </dev/null >/dev/null
check "user list hides passwords" bash -c "! '$HUBS/hubs' user list am-electrical | grep -q -- '$P1'"

# rad <container> <alias:port> <site-secret> <auth|acct> <attrs...>  -> prints reply code or TIMEOUT
rad() {
  local c=$1 dst=$2 site=$3 kind=$4; shift 4
  local o; o=$(printf '%s\n' "$*" | docker exec -u 1000 -i hubstest_$c radclient -r 1 -t 4 -S "/secrets/$site/secret" "$dst" "$kind" 2>&1)
  case "$o" in *"Received Access-Accept"*) echo ACCEPT;; *"Received Access-Reject"*) echo REJECT;;
    *"Received Accounting-Response"*) echo ACCT_OK;; *Received*) echo "OTHER:$o";; *) echo TIMEOUT;; esac
}
MA='Message-Authenticator = 0x00'
pap(){ echo "User-Name = \"$1\", User-Password = \"$2\", $MA"; }
chap(){ echo "User-Name = \"$1\", CHAP-Password = \"$2\", $MA"; }

echo "== authentication"
check "PAP accept (site 1)"            test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap pilot1 "$P1")")" = ACCEPT
check "HTTP-CHAP accept (site 1)"      test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(chap pilot1 "$P1")")" = ACCEPT
check "wrong password rejected"        test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap pilot1 wrong-pass)")" = REJECT
check "wrong CHAP password rejected"   test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(chap pilot1 wrong-pass)")" = REJECT
check "unknown user rejected"          test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap nobody "$P1")")" = REJECT
DEV=02:AA:BB:CC:DD:01
devreq(){ echo "User-Name = \"$1\", User-Password = \"$1\", Calling-Station-Id = \"$2\", $MA"; }
check "device (MAC) sign-in accepted from its own MAC"   test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(devreq $DEV $DEV)")" = ACCEPT
check "device MAC typed from another device rejected"    test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(devreq $DEV 02:AA:BB:CC:DD:99)")" = REJECT
check "device MAC without Calling-Station-Id rejected"   test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap $DEV $DEV)")" = REJECT
check "unknown MAC rejected (falls through to login page)" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(devreq 02:AA:BB:CC:DD:77 02:AA:BB:CC:DD:77)")" = REJECT
check "same username, site 2 own password accepted" test "$(rad nas2 10.98.0.102:1812 site-2 auth "$(pap pilot1 "$P2")")" = ACCEPT
check "site 1 password rejected at site 2" test "$(rad nas2 10.98.0.102:1812 site-2 auth "$(pap pilot1 "$P1")")" = REJECT
# radclient always adds Message-Authenticator, so send a raw Access-Request without it.
noma() { docker exec -u 1000 hubstest_nas1 perl -MIO::Socket::INET -e '
  my $s=IO::Socket::INET->new(PeerAddr=>"10.98.0.101",PeerPort=>1812,Proto=>"udp") or die;
  my $a=join("",map{chr int rand 256}1..16); my $u="pilot1"; my $p=join("",map{chr int rand 256}1..16);
  my $t=pack("CC",1,2+length $u).$u.pack("CC",2,18).$p; $s->send(pack("CCn",1,77,20+length $t).$a.$t);
  my $r=""; vec($r,fileno($s),1)=1; print select($r,undef,undef,3) ? "REPLY" : "TIMEOUT";'; }
check "no Message-Authenticator: dropped" test "$(noma)" = TIMEOUT
REPLY=$(printf '%s\n' "$(pap pilot1 "$P1")" | docker exec -u 1000 -i hubstest_nas1 radclient -x -r 1 -t 2 -S /secrets/am-electrical/secret 10.98.0.101:1812 auth 2>&1 | grep -E 'Mikrotik-Group|Acct-Interim' | tr -s ' ')
check "reply maps to MikroTik profile hubs-1dev" grep -q 'Mikrotik-Group = "hubs-1dev"' <<<"$REPLY"

echo "== tenant isolation"
check "site 2 router -> site 1 alias: no answer"  test "$(rad nas2 10.98.0.101:1812 am-electrical auth "$(pap pilot1 "$P1")")" = TIMEOUT
check "site 2 router w/ own secret -> site 1: no answer" test "$(rad nas2 10.98.0.101:1812 site-2 auth "$(pap pilot1 "$P2")")" = TIMEOUT
check "rogue peer -> site 1 alias: no answer"     test "$(rad rogue 10.98.0.101:1812 am-electrical auth "$(pap pilot1 "$P1")")" = TIMEOUT
check "rogue peer -> container IP directly: no answer" test "$(rad rogue 172.31.251.11:1812 am-electrical auth "$(pap pilot1 "$P1")")" = TIMEOUT
check "site 1 router -> site 2 alias: no answer"  test "$(rad nas1 10.98.0.102:1812 site-2 auth "$(pap pilot1 "$P2")")" = TIMEOUT
check "wrong shared secret: dropped"  test "$(rad nas1 10.98.0.101:1812 site-2 auth "$(pap pilot1 "$P1")")" = TIMEOUT

echo "== people: sign in by username, phone or email; plain-language reject reasons"
rmsg() { printf '%s\n' "$1" | docker exec -u 1000 -i hubstest_nas1 radclient -x -r 1 -t 4 -S "/secrets/am-electrical/secret" 10.98.0.101:1812 auth 2>&1; }
PPW=Phiri-pass-1
PUSER=$(HUBS_VAR="$HUBS_VAR" python3 -c "
import sys; sys.path.insert(0, '$HUBS')
from hubsctl import ops
print(ops.person_add('am-electrical', first='Peter', last='Phiri', phone='0712 888 001', email='Peter.Phiri@Example.com', password='$PPW')[0])")
check "person username defaults to first letter + surname" test "$PUSER" = pphiri
check "sign in with username"                  test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap pphiri $PPW)")" = ACCEPT
check "sign in with local phone number"        test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap 0712888001 $PPW)")" = ACCEPT
check "sign in with international phone"       test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap 255712888001 $PPW)")" = ACCEPT
check "sign in with +255 phone"                test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap +255712888001 $PPW)")" = ACCEPT
check "sign in with email (any letter case)"   test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap peter.phiri@EXAMPLE.com $PPW)")" = ACCEPT
check "sign in with email via HTTP-CHAP"       test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(chap peter.phiri@example.com $PPW)")" = ACCEPT
check "wrong password by phone rejected"       test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap 0712888001 nope-nope)")" = REJECT
check "reject: unknown user says username not found" test -n "$(rmsg "$(pap nobody-here $PPW)" | grep 'Username not found')" 
check "reject: unknown phone says username not found" test -n "$(rmsg "$(pap 0799999999 $PPW)" | grep 'Username not found')"
check "reject: wrong password says wrong password" test -n "$(rmsg "$(pap pphiri nope-nope)" | grep 'Wrong password')"
"$HUBS/hubs" user disable am-electrical pphiri >/dev/null 2>&1
check "reject: disabled account says so" test -n "$(rmsg "$(pap pphiri $PPW)" | grep 'account is disabled')"
check "reject: disabled account by phone says so" test -n "$(rmsg "$(pap 0712888001 $PPW)" | grep 'account is disabled')"
"$HUBS/hubs" user enable am-electrical pphiri >/dev/null 2>&1
# accounting under the typed phone number is stored under the account username; the typed name is kept for disconnects
PSID=ph$(date +%s)
phacct(){ echo "Acct-Status-Type = $1, User-Name = \"0712888001\", Acct-Session-Id = \"$PSID\", NAS-Port-Id = \"bridge\", Calling-Station-Id = \"02:00:00:00:00:44\", Framed-IP-Address = 192.168.88.77, $MA"; }
check "accounting Start under a typed phone number" test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(phacct Start)")" = ACCT_OK
check "session stored under the account username, typed phone kept" test "$(python3 -c "import sqlite3,sys;r=sqlite3.connect(sys.argv[1]).execute('SELECT username, connectinfo_start FROM radacct WHERE acctsessionid=?',(sys.argv[2],)).fetchone();print(r[0]+'/'+r[1] if r else '')" "$HUBS_VAR/sites/am-electrical/db/radius.db" "$PSID")" = "pphiri/0712888001"
check "online list shows the person under the username" bash -c "'$HUBS/hubs' online am-electrical | grep -q 'pphiri.*192.168.88.77'"
check "second device refused while the phone session is open (one device per account)" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap peter.phiri@example.com $PPW)")" = REJECT
docker exec hubstest_nas1 rm -f /tmp/coa
docker exec -d hubstest_nas1 perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new(LocalPort=>3799,Proto=>"udp") or die; $s->recv($b,4096); open F,">/tmp/coa"; print F $b; close F'
"$HUBS/hubs" user disable am-electrical pphiri >/dev/null 2>&1
sleep 1
check "disconnect sends the name the router knows (the typed phone number)" bash -c "docker exec hubstest_nas1 cat /tmp/coa 2>/dev/null | grep -aq 0712888001"
"$HUBS/hubs" user enable am-electrical pphiri >/dev/null 2>&1
python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"UPDATE radacct SET acctstoptime=acctstarttime WHERE acctsessionid=?\",(sys.argv[2],)); c.commit()" "$HUBS_VAR/sites/am-electrical/db/radius.db" "$PSID"
"$HUBS/hubs" user delete am-electrical pphiri >/dev/null 2>&1
check "deleting a person removes the phone sign-in" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap 0712888001 $PPW)")" = REJECT

echo "== notification routing (no network)"
check "notify routing and templates" python3 "$HUBS/tests/notify_test.py" >/dev/null
check "browsing log, retention and router script" python3 "$HUBS/tests/dns_test.py" >/dev/null
check "site policy and tunnel config" python3 "$HUBS/tests/policy_test.py" >/dev/null

echo "== accounting + one session per account"
SID=t$(date +%s)
acct(){ echo "Acct-Status-Type = $1, User-Name = \"pilot1\", Acct-Session-Id = \"$SID\", NAS-Port-Id = \"bridge\", Calling-Station-Id = \"AA:BB:CC:00:00:01\", Framed-IP-Address = 192.168.88.50, Acct-Session-Time = $2, Acct-Input-Octets = $3, Acct-Output-Octets = $4, $MA"; }
check "Accounting Start acknowledged"   test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(acct Start 0 0 0)")" = ACCT_OK
check "second device refused while session open" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap pilot1 "$P1")")" = REJECT
check "Interim-Update acknowledged"     test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(acct Interim-Update 300 1000 5000)")" = ACCT_OK
check "Accounting Stop acknowledged"    test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(acct Stop 600 2000 9000)")" = ACCT_OK
ROW=$(sqlite3 "$HUBS_VAR/sites/am-electrical/db/radius.db" "SELECT nasipaddress||'|'||acctsessiontime||'|'||acctoutputoctets||'|'||(acctstoptime IS NOT NULL) FROM radacct WHERE acctsessionid='$SID'" 2>/dev/null \
  || python3 -c "import sqlite3,sys;r=sqlite3.connect(sys.argv[1]).execute(\"SELECT nasipaddress||'|'||acctsessiontime||'|'||acctoutputoctets||'|'||(acctstoptime IS NOT NULL) FROM radacct WHERE acctsessionid=?\",(sys.argv[2],)).fetchone();print(r[0] if r else '')" "$HUBS_VAR/sites/am-electrical/db/radius.db" "$SID")
check "accounting persisted with real NAS source IP (got $ROW)" test "$ROW" = "10.98.0.13|600|9000|1"
OTHER=$(python3 -c "import sqlite3,sys;print(sqlite3.connect(sys.argv[1]).execute('SELECT COUNT(*) FROM radacct WHERE acctsessionid=?',(sys.argv[2],)).fetchone()[0])" "$HUBS_VAR/sites/site-2/db/radius.db" "$SID")
check "accounting not visible in site 2 DB" test "$OTHER" = 0
check "login accepted again after Stop" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap pilot1 "$P1")")" = ACCEPT

echo "== disable / reset"
"$HUBS/hubs" user disable am-electrical pilot1 >/dev/null
check "disabled user rejected" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap pilot1 "$P1")")" = REJECT
"$HUBS/hubs" user enable am-electrical pilot1 >/dev/null
P3=$(head -c 30 /dev/urandom | base64 | tr -dc a-z0-9 | head -c 10)x3
echo "$P3" | "$HUBS/hubs" user reset am-electrical pilot1 --password-stdin >/dev/null
check "old password rejected after reset" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap pilot1 "$P1")")" = REJECT
check "new password accepted after reset" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap pilot1 "$P3")")" = ACCEPT

echo "== CSV import"
printf 'username,password,note\nguest-a,abc12345,test\nguest-a,abc12345,dup\nbad user,x,\n' > "$(dirname "$HUBS_VAR")/bad.csv"
check "bad CSV rejected, nothing written" bash -c "! '$HUBS/hubs' import am-electrical '$(dirname "$HUBS_VAR")/bad.csv' >/dev/null 2>&1 && ! '$HUBS/hubs' user list am-electrical | grep -q guest-a"
printf 'username,password,note\nguest-a,abc12345,test\nguest-b,,generated\n' > "$(dirname "$HUBS_VAR")/good.csv"
check "dry run writes nothing" bash -c "'$HUBS/hubs' import am-electrical '$(dirname "$HUBS_VAR")/good.csv' --dry-run >/dev/null && ! '$HUBS/hubs' user list am-electrical | grep -q guest-a"
check "import with generated passwords" "$HUBS/hubs" import am-electrical "$(dirname "$HUBS_VAR")/good.csv" --passwords-out "$(dirname "$HUBS_VAR")/gen.csv"
check "imported user can log in" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap guest-a abc12345)")" = ACCEPT
printf 'mac,note\n02-aa-bb-cc-dd-03,fictional camera\nnot-a-mac,x\n' > "$(dirname "$HUBS_VAR")/badmac.csv"
check "device CSV with a non-MAC row rejected" bash -c "! '$HUBS/hubs' import am-electrical '$(dirname "$HUBS_VAR")/badmac.csv' >/dev/null 2>&1"
printf 'mac,note\n02-aa-bb-cc-dd-03,fictional camera\n' > "$(dirname "$HUBS_VAR")/mac.csv"
check "device CSV (mac,note) imported" "$HUBS/hubs" import am-electrical "$(dirname "$HUBS_VAR")/mac.csv"
check "imported device signs in by MAC" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(devreq 02:AA:BB:CC:DD:03 02:aa:bb:cc:dd:03)")" = ACCEPT
"$HUBS/hubs" user disable am-electrical 02:aa:bb:cc:dd:03 >/dev/null
check "disabled device refused" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(devreq 02:AA:BB:CC:DD:03 02:AA:BB:CC:DD:03)")" = REJECT

echo "== plans: speed, minutes per day, validity after first login"
T=$(dirname "$HUBS_VAR")
radout(){ printf '%s\n' "$4" | docker exec -u 1000 -i hubstest_$1 radclient -x -r 1 -t 4 -S "/secrets/$3/secret" "$2" auth 2>&1; }
"$HUBS/hubs" plan set am-electrical guest-30m --label "Guest 30 min" --rate 512k/512k --daily-minutes 30 >/dev/null
"$HUBS/hubs" plan set am-electrical daypass --label "Day pass" --rate 2M/2M --validity-hours 1 >/dev/null
echo "Guest-pass-1" | "$HUBS/hubs" user add am-electrical guest1 --plan guest-30m --password-stdin >/dev/null
O=$(radout nas1 10.98.0.101:1812 am-electrical "$(pap guest1 Guest-pass-1)")
ST=$(sed -n 's/.*Session-Timeout = \([0-9]*\).*/\1/p' <<<"$O" | head -1)
check "guest plan: accepted with 512k/512k rate limit" grep -q 'Mikrotik-Rate-Limit = "512k/512k"' <<<"$O"
check "guest plan: Session-Timeout at most 30 min" test -n "$ST" -a "${ST:-0}" -gt 0 -a "${ST:-9999}" -le 1800
gstop(){ echo "Acct-Status-Type = Stop, User-Name = \"$1\", Acct-Session-Id = \"$2\", NAS-Port-Id = \"bridge\", Calling-Station-Id = \"02:00:00:00:00:0$3\", Framed-IP-Address = 192.168.88.6$3, Acct-Session-Time = $4, Acct-Input-Octets = 1000, Acct-Output-Octets = 5000, $5 $MA"; }
check "accounting: 30 minutes used today" test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(gstop guest1 g1-$(date +%s) 1 1800 "")")" = ACCT_OK
check "guest plan: refused after the daily 30 minutes" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap guest1 Guest-pass-1)")" = REJECT
"$HUBS/hubs" voucher make am-electrical --plan daypass --count 2 --out "$T/codes.txt" >/dev/null
V1=$(sed -n 2p "$T/codes.txt"); V2=$(sed -n 3p "$T/codes.txt")
O=$(radout nas1 10.98.0.101:1812 am-electrical "$(pap "$V1" "$V1")")
ST=$(sed -n 's/.*Session-Timeout = \([0-9]*\).*/\1/p' <<<"$O" | head -1)
check "voucher: new code accepted, valid at most 1 h" test -n "$ST" -a "${ST:-0}" -gt 0 -a "${ST:-9999}" -le 3600
check "voucher: rate limit from its plan" grep -q 'Mikrotik-Rate-Limit = "2M/2M"' <<<"$O"
check "accounting: voucher first used 2 h ago" test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(gstop "$V2" v2-$(date +%s) 2 60 "Event-Timestamp = $(( $(date +%s) - 7200 )),")")" = ACCT_OK
check "voucher: refused once its validity has run out" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap "$V2" "$V2")")" = REJECT
check "voucher list shows the batch with 1 used" bash -c "'$HUBS/hubs' voucher list am-electrical | grep -q 'total=2 *used=1'"

echo "== plan engine: data cap, burst, devices at once, allowed hours, price"
H=$(TZ=Africa/Dar_es_Salaam date +%H | sed 's/^0//')
if [ "$H" -le 20 ]; then OFFFROM=$(printf '%02d:00' $((H+2))); OFFTO=$(printf '%02d:00' $((H+3))); else OFFFROM=00:00; OFFTO=00:01; fi
HUBS_VAR="$HUBS_VAR" python3 - <<PY
import sys; sys.path.insert(0, '$HUBS')
from hubsctl import ops
ops.plan_save('am-electrical', 'bundle', 'Bundle', '1M/1M', 0, 0, data_mb=1, price=5000, devices=2, burst='2M/2M')
ops.plan_save('am-electrical', 'office', 'Office hours', '', 0, 0, window_from='$OFFFROM', window_to='$OFFTO', window_days='Al')
ops.plan_save('am-electrical', 'allday', 'All day', '', 0, 0, window_from='00:00', window_to='23:59')
PY
echo "Bundle-pass-1" | "$HUBS/hubs" user add am-electrical bundle1 --plan bundle --password-stdin >/dev/null
echo "Office-pass-1" | "$HUBS/hubs" user add am-electrical office1 --plan office --password-stdin >/dev/null
echo "Allday-pass-1" | "$HUBS/hubs" user add am-electrical allday1 --plan allday --password-stdin >/dev/null
O=$(rmsg "$(pap bundle1 Bundle-pass-1)")
check "bundle plan: accepted with burst rate limit" grep -q 'Mikrotik-Rate-Limit = "1M/1M 2M/2M 750k/750k 8/8"' <<<"$O"
check "bundle plan: two devices use the -d2 router profile" grep -Eq 'Mikrotik-Group = ".*-d2"' <<<"$O"
O=$(rmsg "$(pap office1 Office-pass-1)")
check "outside allowed hours: refused with a clear message" grep -q "allowed hours" <<<"$O"
O=$(rmsg "$(pap allday1 Allday-pass-1)")
check "inside allowed hours: accepted" grep -q "Access-Accept" <<<"$O"
gbig(){ echo "Acct-Status-Type = $2, User-Name = \"bundle1\", Acct-Session-Id = \"$1\", NAS-Port-Id = \"bridge\", Calling-Station-Id = \"02:00:00:00:00:0b\", Framed-IP-Address = 192.168.88.71, Acct-Session-Time = 60, Acct-Input-Octets = 300000, Acct-Output-Octets = 1500000, $MA"; }
check "accounting: bundle user is mid-session over the cap" test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(gbig cap-$(date +%s) Interim-Update)")" = ACCT_OK
O=$(rmsg "$(pap bundle1 Bundle-pass-1)")
check "data cap used up: login refused with a clear message" grep -q "data bundle is used up" <<<"$O"
"$HUBS/hubs" reconcile --quiet >/dev/null 2>&1
check "data cap used up: the running session is queued for disconnect" bash -c "'$HUBS/hubs' audit --limit 40 | grep -q 'data-cap.disconnect'"
HUBS_VAR="$HUBS_VAR" python3 -c "
import sys; sys.path.insert(0, '$HUBS')
from hubsctl import ops
ops.plan_save('am-electrical', 'dbundle', 'Daily 1MB', '', 0, 0, data_mb=1, data_period='daily')
ops.plan_save('am-electrical', 'mbundle', 'Monthly 1MB', '', 0, 0, data_mb=1, data_period='monthly')"
for u in dbundle1 dbundle2 mbundle1; do pl=dbundle; [ "$u" = mbundle1 ] && pl=mbundle; echo "Per-pass-1" | "$HUBS/hubs" user add am-electrical $u --plan $pl --password-stdin >/dev/null; done
gper(){ echo "Acct-Status-Type = Interim-Update, User-Name = \"$1\", Acct-Session-Id = \"$2\", NAS-Port-Id = \"bridge\", Calling-Station-Id = \"02:00:00:00:00:0c\", Framed-IP-Address = 192.168.88.72, Acct-Session-Time = 60, Acct-Input-Octets = 300000, Acct-Output-Octets = 1500000, Event-Timestamp = $3, $MA"; }
NOWTS=$(date +%s)
check "accounting: dbundle1 used 1.8 MB today" test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(gper dbundle1 pd1-$NOWTS $NOWTS)")" = ACCT_OK
check "accounting: dbundle2 used 1.8 MB two days ago" test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(gper dbundle2 pd2-$NOWTS $((NOWTS - 172800)))")" = ACCT_OK
check "accounting: mbundle1 used 1.8 MB two days ago" test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(gper mbundle1 pm1-$NOWTS $((NOWTS - 172800)))")" = ACCT_OK
O=$(rmsg "$(pap dbundle1 Per-pass-1)")
check "daily data cap used today: refused, renews message" grep -q "renews automatically" <<<"$O"
O=$(rmsg "$(pap dbundle2 Per-pass-1)")
check "daily data cap: yesterday's use does not count" grep -q "Access-Accept" <<<"$O"
if [ "$(TZ=Africa/Dar_es_Salaam date +%d)" -gt 2 ]; then
  O=$(rmsg "$(pap mbundle1 Per-pass-1)")
  check "monthly data cap: use earlier this month still counts" grep -q "renews automatically" <<<"$O"
fi
check "plans list shows price, devices and burst" bash -c "'$HUBS/hubs' plan list am-electrical | grep bundle | grep -q 'price 5,000' && '$HUBS/hubs' plan list am-electrical | grep bundle | grep -q '2 devices'"

echo "== monitoring and disconnect (RADIUS Disconnect-Request to the router)"
docker exec hubstest_nas1 rm -f /tmp/coa
docker exec -d hubstest_nas1 perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new(LocalPort=>3799,Proto=>"udp") or die; $s->recv($b,4096); open F,">/tmp/coa"; print F $s->peerhost; close F'
gstart(){ echo "Acct-Status-Type = Start, User-Name = \"pilot2\", Acct-Session-Id = \"$1\", NAS-Port-Id = \"bridge\", Calling-Station-Id = \"02:00:00:00:00:09\", Framed-IP-Address = 192.168.88.69, $MA"; }
check "accounting Start for pilot2" test "$(rad nas1 10.98.0.101:1813 am-electrical acct "$(gstart k-$(date +%s))")" = ACCT_OK
check "online list shows pilot2 with MAC and IP" bash -c "'$HUBS/hubs' online am-electrical | grep pilot2 | grep -q '02:00:00:00:00:09 *192.168.88.69'"
"$HUBS/hubs" user disable am-electrical pilot2 >/dev/null 2>&1
sleep 1
"$HUBS/hubs" user enable am-electrical pilot2 >/dev/null 2>&1
check "disabling an online user disconnects it (reached the router from the site's RADIUS address)" test "$(docker exec hubstest_nas1 cat /tmp/coa 2>/dev/null)" = 10.98.0.101
check "disconnect recorded in the audit log" bash -c "'$HUBS/hubs' audit | grep -q 'session.disconnect'"
check "report summarises usage" bash -c "'$HUBS/hubs' report am-electrical --days 1 | grep -q 'sessions'"
"$HUBS/hubs" report am-electrical --days 1 --csv "$T/sessions.csv" >/dev/null
check "sessions CSV has guest1 with its MAC" grep -q 'guest1,user,guest-30m,02:00:00:00:00:01' "$T/sessions.csv"

echo "== export, edit and re-import (update existing users)"
"$HUBS/hubs" export am-electrical "$T/export.csv" >/dev/null
check "export lists users with plan, without passwords" grep -qx 'guest1,,guest-30m,active,,,,,,' "$T/export.csv"
check "export leaves vouchers out" bash -c "! grep -q '^$V1,' '$T/export.csv'"
sed 's/^guest1,,guest-30m,active,,,,,,$/guest1,,standard,disabled,,,,,,moved/' "$T/export.csv" > "$T/reimport.csv"
check "re-import of the edited export applies" "$HUBS/hubs" import am-electrical "$T/reimport.csv"
check "re-import disabled guest1" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap guest1 Guest-pass-1)")" = REJECT
check "re-import kept other passwords (pilot2 unchanged)" bash -c "'$HUBS/hubs' user list am-electrical | grep -q '^pilot2 *active'"
"$HUBS/hubs" export am-electrical "$T/export2.csv" >/dev/null
check "re-import moved guest1 to standard with the new note" grep -qx 'guest1,,standard,disabled,,,,,,moved' "$T/export2.csv"

echo "== secrets stay out of logs"
LOGS=$(docker logs hubstest_radius_am_electrical 2>&1; docker logs hubstest_radius_site_2 2>&1)
SEC1=$(cat "$HUBS_VAR/sites/am-electrical/secret"); SEC2=$(cat "$HUBS_VAR/sites/site-2/secret")
leak=0; for s in "$P1" "$P2" "$P3" abc12345 "$SEC1" "$SEC2"; do grep -qF -- "$s" <<<"$LOGS" && leak=1; done
check "no passwords or secrets in RADIUS logs" test $leak = 0
check "post-auth table stores no passwords" test "$(python3 -c "import sqlite3,sys;print(sqlite3.connect(sys.argv[1]).execute(\"SELECT COUNT(*) FROM radpostauth WHERE pass<>''\").fetchone()[0])" "$HUBS_VAR/sites/am-electrical/db/radius.db")" = 0
check "audit log has no passwords" bash -c "! '$HUBS/hubs' audit --limit 200 | grep -qF -- '$P1'"
check "no host listener on 1812/1813" bash -c "! ss -Huln | grep -qE ':181[23] '"

echo "== reload safety"
"$HUBS/hubs" apply >/dev/null && ok "apply with no change is a no-op" || bad "apply no-op"

echo "== admin web UI"
TD="$(dirname "$HUBS_VAR")"
PAPW=$(head -c 30 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 20)
SAPW=$(head -c 30 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 20)
python3 - "$HUBS_VAR" <<'PY'
import sqlite3,sys; c=sqlite3.connect(sys.argv[1]+"/control/hubs.db")
c.execute("DELETE FROM admins WHERE username IN ('hubsplat','s2admin','s3admin','bminja','idleadm','t3admin')"); c.execute("DELETE FROM site_requests")
c.execute("DELETE FROM sites WHERE id='site-3'"); c.execute("DELETE FROM tenants WHERE id IN ('site-3','wifi3')"); c.commit()
PY
rm -rf "$HUBS_VAR/sites/site-3"; docker rm -f hubstest_radius_site_3 >/dev/null 2>&1
for u in bulk1 bulk2 bulk3; do "$HUBS/hubs" user delete site-2 $u >/dev/null 2>&1; done
echo "$PAPW" | "$HUBS/hubs" admin add hubsplat --role platform --password-stdin >/dev/null
echo "$SAPW" | "$HUBS/hubs" admin add s2admin --role site --sites site-2 --password-stdin >/dev/null
"$HUBS/hubs" user delete site-2 webuser >/dev/null 2>&1
"$HUBS/hubs" user delete site-2 npmuser >/dev/null 2>&1
"$HUBS/hubs" user delete site-2 guestreg1 >/dev/null 2>&1
"$HUBS/hubs" user delete site-2 eonly >/dev/null 2>&1
"$HUBS/hubs" user delete am-electrical pphiri >/dev/null 2>&1
python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DELETE FROM hubs_registrations'); c.commit()" "$HUBS_VAR/sites/site-2/db/radius.db" 2>/dev/null || true
"$HUBS/hubs" user delete site-2 02:AA:BB:CC:DD:02 >/dev/null 2>&1
# Tests use their own image tag, rebuilt from the working tree each run; the live hubs-admin:1 is never touched.
docker build -q -t hubs-admin:test -f "$HUBS/admin/Dockerfile" "$HUBS" >/dev/null || bad "build test admin image"
PSEC=$(head -c 30 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 24)
( umask 077; printf 'HUBS_PORTAL_SECRET=%s\n' "$PSEC" > "$HUBS_VAR/admin.env" )
"$HUBS/hubs" up --with-admin >/dev/null 2>&1 || bad "admin up"
docker compose -f "$HUBS_VAR/compose.yml" --project-directory "$HUBS_VAR" up -d --force-recreate admin >/dev/null 2>&1
for i in $(seq 20); do docker exec hubstest_admin python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=2)" 2>/dev/null && break; sleep 1; done
: > "$TD/webpw"; chmod 600 "$TD/webpw"
docker run --rm --network hubstest-admin -u 1000 -v "$HUBS/tests:/t:ro" -v "$TD:/o" --entrypoint python hubs-admin:test \
  /t/web_test.py http://hubstest_admin:8080 hubsplat "$PAPW" s2admin "$SAPW" /o/webpw "$PSEC"
WR=$?; [ $WR = 0 ] && ok "web suite" || { bad "web suite"; docker logs --tail 40 hubstest_admin 2>&1 | grep -i 'internal error\|Traceback\|Error' | head -10; }
python3 -c "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"UPDATE admin_sessions SET last_seen=last_seen-7200 WHERE username='idleadm'\"); c.commit()" "$HUBS_VAR/control/hubs.db"
WPW=$(cat "$TD/webpw")
read -r REGU REGOLD REGNEW < "$TD/webpw.reg" 2>/dev/null; rm -f "$TD/webpw.reg"
check "self-registered guest logs in with the changed password" test "$(rad nas2 10.98.0.102:1812 site-2 auth "$(pap "$REGU" "$REGNEW")")" = ACCEPT
check "the old password no longer works" test "$(rad nas2 10.98.0.102:1812 site-2 auth "$(pap "$REGU" "$REGOLD")")" = REJECT
echo "== reconcile activates the site requested in the web UI"
"$HUBS/hubs" reconcile || bad "reconcile"
check "site-3 container running" bash -c "docker ps --format '{{.Names}}' | grep -qx hubstest_radius_site_3"
check "site-3 request marked done" bash -c "'$HUBS/hubs' site list | grep -q '^site-3 .*container'"
for i in $(seq 20); do docker exec hubstest_admin python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=2)" 2>/dev/null && break; sleep 1; done
docker run --rm --network hubstest-admin -u 1000 -v "$HUBS/tests:/t:ro" -v "$TD:/o" --entrypoint python hubs-admin:test \
  /t/web_test.py http://hubstest_admin:8080 hubsplat "$PAPW" s2admin "$SAPW" /o/webpw "$PSEC" 2
[ $? = 0 ] && ok "web suite phase 2" || bad "web suite phase 2"
W3=$(cat "$TD/webpw"); rm -f "$TD/webpw" "$TD/webpw.s3" "$TD/webpw.idle"
sleep 2
check "user bulk-imported on web into new site logs in via RADIUS" test "$(rad nas3 10.98.0.103:1812 site-3 auth "$(pap wifi1 "$W3")")" = ACCEPT
check "new site isolated: site-1 router cannot use site-3" test "$(rad nas1 10.98.0.103:1812 site-3 auth "$(pap wifi1 "$W3")")" = TIMEOUT
check "reconcile is idempotent" bash -c "'$HUBS/hubs' reconcile --quiet"
check "user created in web UI can log in via RADIUS" test "$(rad nas2 10.98.0.102:1812 site-2 auth "$(pap webuser "$WPW")")" = ACCEPT
check "admin container has no docker.sock / secrets" bash -c "! docker exec hubstest_admin sh -c 'ls /var/run/docker.sock /var/hubs/sites/*/secret' >/dev/null 2>&1"
check "admin UI not published on host" test -z "$(docker port hubstest_admin)"
docker stop hubstest_admin >/dev/null
check "RADIUS keeps working with the admin UI stopped" test "$(rad nas1 10.98.0.101:1812 am-electrical auth "$(pap pilot1 "$P3")")" = ACCEPT
docker start hubstest_admin >/dev/null
check "admin logs contain no passwords or portal secret" bash -c "! docker logs hubstest_admin 2>&1 | grep -qF -e '$WPW' -e '$PSEC'"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
