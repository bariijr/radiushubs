#!/bin/sh
# Hubs FreeRADIUS entrypoint. Config is mounted read-only at /etc/freeradius,
# the site's SQLite database at /data. Secrets are never echoed.
set -eu
mkdir -p /tmp/hubs-run && chown hubs:hubs /tmp/hubs-run
if [ -n "${HUBS_VPN_GW:-}" ] && [ -n "${HUBS_NAS_IP:-}" ]; then
  # Replies to the NAS must go back through the VPN container (wg-easy), which
  # undoes its DNAT. Only the site's NAS /32 is routed there.
  ip route replace "${HUBS_NAS_IP}/32" via "${HUBS_VPN_GW}"
  echo "hubs: route ${HUBS_NAS_IP}/32 via ${HUBS_VPN_GW}"
fi
DROP="setpriv --reuid=hubs --regid=hubs --init-groups --inh-caps=-all"
if [ "${1:-}" = "check" ]; then
  exec $DROP freeradius -XC
fi
exec $DROP freeradius -f -l stdout "$@"
