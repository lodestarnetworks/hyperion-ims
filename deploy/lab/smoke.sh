#!/usr/bin/env bash
# Run as an ordinary user on a Linux lab host with user namespaces enabled.
set -euo pipefail
umask 077
if [[ $# -gt 1 || ( $# == 1 && $1 != --epc && $1 != --qci1 ) ]]; then
    echo "Usage: $0 [--epc | --qci1]" >&2
    exit 2
fi
lab=$(cd "$(dirname "$0")" && pwd)
ims=$(cd "$lab/../.." && pwd)
base=$(dirname "$ims")
repos=(hyperion-hss)
if [[ $# == 1 ]]; then
    repos+=(hyperion-mme hyperion-sgw-pgw)
    python3 -c 'import os, sys; sys.exit(0 if hasattr(os,"unshare") else "EPC lab needs Python 3.12+ on Linux")'
    [[ -c /dev/net/tun ]] || { echo "EPC lab needs /dev/net/tun" >&2; exit 1; }
fi
for repo in "${repos[@]}"; do
    if [[ ! -f "$base/$repo/go.mod" ]]; then
        echo "Missing sibling checkout $base/$repo. See docs/HYPERION.md." >&2
        exit 1
    fi
done
python3 -c 'import yaml'
unshare -Urn true || { echo "Use a VM with unprivileged user and network namespaces enabled." >&2; exit 1; }
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
scratch=$(cd "$scratch" && pwd)
bin="$scratch/bin"
mkdir "$bin"
(cd "$ims" && go build -mod=readonly -trimpath -o "$bin/" ./cmd/hyperion-ims ./cmd/hyperion-ims-probe)
(cd "$base/hyperion-hss" && CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$bin/" ./cmd/hyperion-hss)
if [[ $# == 1 ]]; then
    (cd "$base/hyperion-mme" && go build -mod=readonly -trimpath -o "$bin/" ./cmd/hyperion-mme)
    "$lab/epc/build.sh" "$base/hyperion-mme" "$bin"
    (cd "$base/hyperion-sgw-pgw" && CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$bin/" ./cmd/{sgw-c,sgw-u,pgw-c,pgw-u})
fi
# Restrict the fixture's settings and secrets to the fresh namespace.
(
    cd "$scratch"
    exec env -i PATH="$PATH" HOME="$scratch" LC_ALL=C.UTF-8 \
        unshare -Urnmpf --mount-proc --kill-child python3 "$lab/smoke.py" "$@"
)
echo "PASS: the lab stopped and the test data will be removed."
