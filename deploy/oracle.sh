#!/usr/bin/env bash
# Makes a computer for the relay at Oracle Cloud and prints its address. What is there already
# stays as it is, so run it again after a failure, or when Oracle has taken the computer back: the
# address remains the same.
#
# Needs `oci` with a configured account, and these:
#   COMPARTMENT  where to make it: the number of the tenancy will do
#   SSH_FROM     who may log in, for example 203.0.113.7/32
#   SSH_KEY      the file of the public key for that
set -euo pipefail
: "${COMPARTMENT:?}" "${SSH_FROM:?}" "${SSH_KEY:?}"
export SUPPRESS_LABEL_WARNING=True PYTHONWARNINGS=ignore

name=sei-relay
errors=$(mktemp)
mine=(--compartment-id "$COMPARTMENT")

say() { echo "$*" >&2; }
# The first one of ours that a list has, or nothing.
first() {
  "$@" "${mine[@]}" --all --query "data[?\"display-name\"=='$name'] | [0].id" --raw-output 2>"$errors" ||
    { cat "$errors" >&2; return 1; }
}
new() { "$@" --display-name "$name" --query data.id --raw-output; }

vcn=$(first oci network vcn list --lifecycle-state AVAILABLE)
if [ -z "$vcn" ]; then
  say "network"
  vcn=$(new oci network vcn create "${mine[@]}" --cidr-blocks '["10.0.0.0/16"]' --wait-for-state AVAILABLE)
fi
of_vcn() { oci network vcn get --vcn-id "$vcn" --query "data.\"$1\"" --raw-output; }

gateway=$(first oci network internet-gateway list --vcn-id "$vcn")
if [ -z "$gateway" ]; then
  gateway=$(new oci network internet-gateway create "${mine[@]}" --vcn-id "$vcn" --is-enabled true --wait-for-state AVAILABLE)
fi
oci network route-table update --force --rt-id "$(of_vcn default-route-table-id)" --route-rules \
  "[{\"destination\": \"0.0.0.0/0\", \"destinationType\": \"CIDR_BLOCK\", \"networkEntityId\": \"$gateway\"}]" >/dev/null

# Protocols 6, 17 and 1 are TCP, UDP and ICMP. Without type 3 a sender cannot find the packet size.
tcp() { echo "{\"source\": \"$1\", \"protocol\": \"6\", \"tcpOptions\": {\"destinationPortRange\": {\"min\": $2, \"max\": $2}}}"; }
all=0.0.0.0/0
oci network security-list update --force --security-list-id "$(of_vcn default-security-list-id)" \
  --egress-security-rules "[{\"destination\": \"$all\", \"protocol\": \"all\"}]" \
  --ingress-security-rules "[$(tcp "$SSH_FROM" 22), $(tcp $all 80), $(tcp $all 443),
    {\"source\": \"$all\", \"protocol\": \"17\", \"udpOptions\": {\"destinationPortRange\": {\"min\": 7842, \"max\": 7842}}},
    {\"source\": \"$all\", \"protocol\": \"1\", \"icmpOptions\": {\"type\": 3}}]" >/dev/null

subnet=$(first oci network subnet list --vcn-id "$vcn" --lifecycle-state AVAILABLE)
if [ -z "$subnet" ]; then
  subnet=$(new oci network subnet create "${mine[@]}" --vcn-id "$vcn" --cidr-block 10.0.0.0/24 --wait-for-state AVAILABLE)
fi

instance=
for state in RUNNING PROVISIONING STARTING; do
  [ -n "$instance" ] || instance=$(first oci compute instance list --lifecycle-state $state)
done
if [ -z "$instance" ]; then
  zones=$(oci iam availability-domain list "${mine[@]}" --query 'join(`\n`, data[].name)' --raw-output)
  image=$(oci compute image list "${mine[@]}" --operating-system 'Canonical Ubuntu' \
    --operating-system-version 24.04 --shape VM.Standard.A1.Flex --sort-by TIMECREATED \
    --query 'data[0].id' --raw-output)
  for try in $(seq 1440); do
    for zone in $zones; do
      # 2 processors and 12 GB are what Oracle gives for nothing.
      if instance=$(new oci --no-retry compute instance launch "${mine[@]}" --availability-domain "$zone" \
        --shape VM.Standard.A1.Flex --shape-config '{"ocpus": 2, "memoryInGBs": 12}' \
        --image-id "$image" --subnet-id "$subnet" --assign-public-ip false \
        --ssh-authorized-keys-file "$SSH_KEY" 2>"$errors"); then
        break 2
      fi
      instance=
      if ! grep -qiE 'out of (host )?capacity|TooManyRequests|timed? ?out' "$errors"; then
        cat "$errors" >&2
        exit 1
      fi
    done
    say "$(date -u +%FT%TZ) no free computer, try $try"
    sleep 60
  done
  [ -n "$instance" ] || exit 1
fi
say "computer"
until [ "$(oci compute instance get --instance-id "$instance" --query 'data."lifecycle-state"' --raw-output)" = RUNNING ]; do sleep 5; done

card=$(oci compute instance list-vnics --instance-id "$instance" --query 'data[0].id' --raw-output)
inside=$(oci network private-ip list --vnic-id "$card" --query 'data[0].id' --raw-output)
address=$(first oci network public-ip list --scope REGION --lifetime RESERVED)
if [ -z "$address" ]; then
  address=$(new oci network public-ip create "${mine[@]}" --lifetime RESERVED --private-ip-id "$inside")
else
  oci network public-ip update --force --public-ip-id "$address" --private-ip-id "$inside" >/dev/null
fi
oci network public-ip get --public-ip-id "$address" --query 'data."ip-address"' --raw-output
