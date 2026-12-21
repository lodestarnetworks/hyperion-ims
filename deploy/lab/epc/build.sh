#!/usr/bin/env bash
# Compile the simulated eNodeB and UEs from the separate Hyperion MME tree.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "Usage: $0 HYPERION_MME_SOURCE OUTPUT_DIRECTORY" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
mme=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
temp=$(cd "$temp" && pwd)

# Expose the attach accept to the test to check the P-CSCF returned in PCO.
# An overlay leaves both checkouts unchanged.
python3 - "$here" "$mme" "$temp" <<'PY'
import json
import sys
from pathlib import Path
here, source, temp = map(Path, sys.argv[1:])
sim = source / "cmd/hyperion-sim"
enb = sim / "enb.go"
text = enb.read_text()
# Preserve the standard ESM Information exchange unless the test requests
# APN and PCO in the initial PDN Connectivity Request.
for old, new in [
    ("u.pdnEBI = act.EBI", "u.lastAccept = acc\n\tu.pdnEBI = act.EBI"),
    ("type ueSim struct {", "type ueSim struct {\n\tinitialPCO bool"),
    ("esmInfo := uint8(1)", "esmInfo := uint8(1)\n\tif u.initialPCO { esmInfo = 0 }"),
    (".SetU8(nas.FESMInfoFlag, esmInfo)", """.SetU8(nas.FESMInfoFlag, esmInfo)
    if u.initialPCO {
        pco := &nas.PCO{}
        pco.Add(nas.PCODNSv4, nil)
        pco.Add(nas.PCOPCSCFv4, nil)
        pco.Add(nas.PCOIPAllocNAS, nil)
        esm.Set(nas.FAPN, nas.EncodeAPN(apn)).Set(nas.FPCO, pco.Encode())
    }"""),
    ("if !u.emergency {\n\t\tif _, err := u.expectNAS(nas.ESMInfoRequest)",
     "if !u.emergency && !u.initialPCO {\n\t\tif _, err := u.expectNAS(nas.ESMInfoRequest)"),
]:
    if text.count(old) != 1:
        sys.exit("Unsupported hyperion-sim version. See docs/HYPERION.md for tested revisions.")
    text = text.replace(old, new)
(temp / "enb.go").write_text(text)
(temp / "overlay.json").write_text(json.dumps({"Replace": {
    str(enb): str(temp / "enb.go"),
    str(sim / "ims_epc_test.go"): str(here / "radio_test.go.in"),
}}))
PY
cd "$mme"
go test -trimpath -mod=readonly -overlay "$temp/overlay.json" -c -o "$out/radio" ./cmd/hyperion-sim
