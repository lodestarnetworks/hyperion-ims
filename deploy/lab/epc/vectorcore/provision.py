"""Seed two synthetic SIMs in the empty VectorCore guest database."""

import json
import os
from pathlib import Path
import urllib.request

if os.environ.get("MIXED_EPC_LAB") != "1" or Path.cwd() != Path("/lab"):
    raise SystemExit("Only run inside the disposable test guest.")


def request(path, **fields):
    data = json.dumps(fields).encode() if fields else None
    req = urllib.request.Request(
        "http://127.0.0.1:8080/api/v1/" + path,
        data=data,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5) as response:
        return json.load(response)


if request("ims_subscriber")["total"] or request("subscriber/auc")["total"]:
    raise SystemExit("Expected an empty guest database.")
apn = request(
    "apn", apn="ims", apn_ambr_dl=99999999, apn_ambr_ul=99999999, ip_version=0, qci=5
)["apn_id"]
profile = request(
    "ims_subscriber/ifc_profile",
    name="lab",
    xml_data="""<PublicIdentity><Identity>sip:{imsi}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity></PublicIdentity>
<PublicIdentity><Identity>tel:+{msisdn}</Identity></PublicIdentity>
<PublicIdentity><Identity>sip:+{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity></PublicIdentity>""",
)["ifc_profile_id"]
for suffix in (1, 3):
    imsi = f"00101000000000{suffix}"
    msisdn = f"44770090000{suffix}"
    # Public 3GPP TS 35.207 test set 1. Never use these keys on a live network.
    auc = request(
        "subscriber/auc",
        imsi=imsi,
        ki="465b5ce8b199b49faa5f0a2ee238a6bc",
        opc="cd63cb71954a9f4e48a5994e37a02baf",
        amf="8000",
    )["auc_id"]
    subscriber = request(
        "subscriber",
        imsi=imsi,
        msisdn=msisdn,
        auc_id=auc,
        default_apn=apn,
        apn_list=str(apn),
        enabled=True,
    )
    if Path("voice-bearers").exists():
        # Match the addresses allocated in this two-UE, single-APN fixture.
        request(
            "subscriber/routing",
            subscriber_id=subscriber["subscriber_id"],
            apn_id=apn,
            ip_version=0,
            ip_address={1: "10.45.0.2", 3: "10.45.0.3"}[suffix],
        )
    request("ims_subscriber", ifc_profile_id=profile, imsi=imsi, msisdn=msisdn)
