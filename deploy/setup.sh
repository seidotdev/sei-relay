#!/usr/bin/env bash
# Runs the relay on an Ubuntu computer, as root. `deploy.sh` calls it. Run it again for a new version
# or other options: it changes only what differs.
#
#   HOST         the name of the relay, whose DNS record points here already
#   MAIL         where Let's Encrypt can reach you
#   PROGRAM      the file of the relay
#   ACCOUNT_KEY  NUMBER:KEY of the sign-in service
#   BLOCK_LIST   where that lists blocked accounts
#   ACCOUNT_MESSAGES  what one account may send here in a day, or nothing for no limit
set -euo pipefail
: "${HOST:?}" "${MAIL:?}" "${PROGRAM:?}" "${ACCOUNT_KEY:?}" "${BLOCK_LIST:?}"
# An account can use every official relay, so each of them has to hold a share.
ACCOUNT_MESSAGES=${ACCOUNT_MESSAGES:-0}
if [[ $HOST == *.sei.dev && ! $ACCOUNT_MESSAGES =~ ^[1-9][0-9]*$ ]]; then
  echo "$HOST needs ACCOUNT_MESSAGES, which must be more than 0" >&2
  exit 1
fi
export DEBIAN_FRONTEND=noninteractive

# The Ubuntu image of Oracle refuses everything but SSH by itself, whatever the network allows.
for rule in 'tcp 80' 'tcp 443' 'udp 7842'; do
  set -- $rule
  iptables -C INPUT -p "$1" --dport "$2" -j ACCEPT 2>/dev/null || iptables -I INPUT -p "$1" --dport "$2" -j ACCEPT
done
if command -v netfilter-persistent >/dev/null; then netfilter-persistent save >/dev/null 2>&1; fi

command -v certbot >/dev/null || { apt-get -qq update && apt-get -qq install -y certbot; } >/dev/null
# Ubuntu installs security updates by itself. Some of them need a restart.
echo 'Unattended-Upgrade::Automatic-Reboot "true";' >/etc/apt/apt.conf.d/60sei-relay

# The relay reads its certificate only at the start.
certbot certonly --quiet --non-interactive --standalone --agree-tos --keep-until-expiring \
  --email "$MAIL" --domain "$HOST" --deploy-hook 'systemctl try-restart sei-relay'

install -m 755 "$PROGRAM" /usr/local/bin/sei-relay.new
mv /usr/local/bin/sei-relay.new /usr/local/bin/sei-relay
cat >/etc/systemd/system/sei-relay.service <<UNIT
[Unit]
Description=Sei relay
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/sei-relay --url https://$HOST --https [::]:443 \\
  --tls-cert %d/cert --tls-key %d/key --state %S/sei-relay --metrics 127.0.0.1:9090 \\
  --account-key $ACCOUNT_KEY --block-list $BLOCK_LIST --account-messages $ACCOUNT_MESSAGES
LoadCredential=cert:/etc/letsencrypt/live/$HOST/fullchain.pem
LoadCredential=key:/etc/letsencrypt/live/$HOST/privkey.pem
DynamicUser=yes
StateDirectory=sei-relay
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectHome=yes
PrivateDevices=yes
LimitNOFILE=65536
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --quiet sei-relay
systemctl restart sei-relay
for _ in $(seq 20); do
  [ "$(curl -sk --max-time 2 "https://localhost/healthz")" = ok ] && exit 0
  sleep 1
done
journalctl -u sei-relay -n 20 --no-pager >&2
exit 1
