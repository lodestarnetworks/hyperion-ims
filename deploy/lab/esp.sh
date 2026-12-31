#!/usr/bin/env bash
# Isolate every kernel security association and route in disposable namespaces.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
if [[ $EUID -eq 0 ]]; then
    echo 'Run as an ordinary user with unprivileged user namespaces enabled.' >&2
    exit 1
fi
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
go test -mod=readonly -c -o "$scratch/" ./internal/ipsec ./internal/pcscf ./internal/app
unshare -Urn env HYPERION_IPSEC_NETNS=1 "$scratch/ipsec.test" \
    -test.run '^TestKernelDatapath$' -test.timeout=45s -test.v
unshare -Urn env HYPERION_IPSEC_NETNS=1 "$scratch/ipsec.test" \
    -test.run '^TestKernelHandover$' -test.timeout=45s -test.v
unshare -Urn env HYPERION_IPSEC_NETNS=1 "$scratch/pcscf.test" \
    -test.run '^TestAssociationsAfterARestart$' -test.timeout=45s -test.v
unshare -Urnmfp --mount-proc --kill-child bash -eu -c '
    mount --make-rprivate /
    mount -t tmpfs none /run
    mkdir /run/netns
    ip link set lo up
    ip netns add ue
    ip link add pcscf type veth peer name phone netns ue
    ip address add 192.0.2.1/24 dev pcscf
    ip link set pcscf up
    ip -n ue link set lo up
    ip -n ue address add 192.0.2.2/24 dev phone
    ip -n ue link set phone up
    cd internal/app
    HYPERION_TEST_GM_NETNS=ue "$1" -test.v -test.timeout=45s \
        -test.run "^TestGmTCPAuthenticatedRenewalOverESP$"
' _ "$scratch/app.test"
