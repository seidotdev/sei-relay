#!/usr/bin/env bash
# Makes an official relay, or makes it again after the computer is gone:
#
#   ./deploy.sh SETTINGS PROGRAM
#
# SETTINGS is a file with the variables that oracle.sh and setup.sh name, one NAME=VALUE a line. It
# needs no secret. PROGRAM is the relay for arm64 Linux. The first time it stops when the computer has
# its address: make the DNS record then, and run it again.
set -euo pipefail
cd "$(dirname "$0")"
settings=$(realpath "$1") program=$(realpath "$2")
set -a
. "$settings"
set +a
# An account can use every official relay, so each of them has to hold a share.
if [[ ! ${ACCOUNT_MESSAGES:-} =~ ^[1-9][0-9]*$ ]]; then
  echo "an official relay needs ACCOUNT_MESSAGES, which must be more than 0" >&2
  exit 1
fi

address=$(./oracle.sh)
echo "address: $address"
hosts=$(dirname "$settings")/known_hosts
to=(-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$hosts" -o ConnectTimeout=5 -o BatchMode=yes -i "${SSH_KEY%.pub}")
# A new computer has a new key. An attacker who answers instead gets nothing: there is no secret.
until ssh "${to[@]}" "ubuntu@$address" true 2>/tmp/sei-relay-ssh; do
  if grep -q 'HOST IDENTIFICATION' /tmp/sei-relay-ssh; then ssh-keygen -q -R "$address" -f "$hosts"; fi
  sleep 3
done

if [ "$(dig +short A "$HOST" @1.1.1.1)" != "$address" ]; then
  echo "now let $HOST point to $address, without a proxy in between, and run this again" >&2
  exit 1
fi
scp -q "${to[@]}" "$program" "ubuntu@$address:/tmp/sei-relay"
scp -q "${to[@]}" setup.sh "ubuntu@$address:/tmp/setup.sh"
ssh "${to[@]}" "ubuntu@$address" sudo env "HOST=$HOST" "MAIL=$MAIL" PROGRAM=/tmp/sei-relay \
  "ACCOUNT_KEY=$ACCOUNT_KEY" "BLOCK_LIST=$BLOCK_LIST" \
  "ACCOUNT_MESSAGES=$ACCOUNT_MESSAGES" bash /tmp/setup.sh
[ "$(curl -s --max-time 5 "https://$HOST/healthz")" = ok ]
echo "https://$HOST runs"
