# FreeRADIUS 3.2.7, official image pinned by digest. Adds only iproute2 so the
# entrypoint can route replies for the site's NAS /32 back through the VPN gateway.
FROM freeradius/freeradius-server:3.2.7@sha256:42b05de4405b1e745686b9ed0f70307fd43e998b850b3e6bd936733a8c260595
ARG HUBS_UID=1000
ARG HUBS_GID=1000
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g ${HUBS_GID} hubs && useradd -u ${HUBS_UID} -g hubs -M -s /usr/sbin/nologin hubs
COPY entrypoint.sh /hubs-entrypoint.sh
ENTRYPOINT ["/hubs-entrypoint.sh"]
