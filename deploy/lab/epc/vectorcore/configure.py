"""Generate lab YAML from the pinned upstream configuration examples."""

import sys
from pathlib import Path

import yaml

out = Path(sys.argv[1])


def save(role, data):
    (out / (role + ".yaml")).write_text(yaml.safe_dump(data, sort_keys=False))


mme = yaml.safe_load(Path("mme/config/mme.yaml.example").read_text())
mme["s1ap"]["bind_address"] = "10.77.0.2"
mme["diameter"]["peers"] = [
    dict(name="hss", address="127.0.0.1:3868", transport="tcp")
]
mme["s11"]["bind_address"] = "10.77.0.2"
gw = mme["gateway_selection"]
gw["dns"].update(enabled=False, sgw_enabled=False, pgw_enabled=False)
gw["sgw"]["sgw_address"] = "10.77.0.30:2123"
gw["pgw"]["pgw_address"] = "10.77.0.40:2123"
mme["nas"]["eps_network_feature_support"]["ims_voice_over_ps"] = True
mme["operator"]["nitz"].update(timezone="UTC", timezone_offset_minutes=0, daylight_saving=0)
mme["database"].update(mode="memory", database="/tmp/mme.db")
mme["api"]["bind_address"] = "127.0.0.1"
save("mme", mme)

for index, role in enumerate(["sgw-c", "sgw-u", "smf", "upf"]):
    if role.startswith("sgw-"):
        source = Path(f"sgw/configs/interop/{role}-lab.yaml").read_text()
        source = source.replace("10.90.250.10", "10.77.0.30")
        source = source.replace("10.90.250.11", "10.77.0.31")
    else:
        source = Path(f"upf/configs/{role}.yaml").read_text()
    cfg = yaml.safe_load(source)
    cfg["logging"]["file"] = ""
    cfg["api"]["listen"] = f"127.0.0.1:{9000 + index}"
    cfg["metrics"]["listen"] = f"127.0.0.1:{9100 + index}"
    if role == "sgw-u":
        cfg["dataplane"]["attach_on_start"] = False  # SGW-U userspace forwarding
        cfg["interfaces"]["user"]["lab_user_plane"]["ifname"] = "gw0"
    if role == "smf":
        cfg["smf"].update(plmn=dict(mcc="001", mnc="01"), recovery_state_dir="/tmp/smf")
        cfg["gtpc"]["s5c"]["listen"] = "10.77.0.40:2123"
        cfg["pfcp"].update(listen="10.77.0.40:8805", upf_addr="10.77.0.41:8805")
        cfg["apns"] = [
            dict(
                name="ims",
                ipv4_pool="10.45.0.0/24",
                network_instance="ims",
                mtu=1400,
                pcscf=["198.18.0.1"],
            )
        ]
        if (out / "voice-bearers").exists():
            realm = "epc.mnc001.mcc001.3gppnetwork.org"
            cfg["diameter"].update(
                origin_host="smf." + realm,
                origin_realm=realm,
                peers=[dict(name="hss", address="127.0.0.1:3868", transport="tcp")],
            )
            cfg["gx"].update(enabled=True, destination_realm=realm)
        cfg.pop("local_policy", None)
        cfg.pop("radius", None)
    if role == "upf":
        cfg["pfcp"].update(listen="10.77.0.41:8805", node_ip="10.77.0.41")
        cfg["dataplane"].update(
            s5u_ifname="s5u",
            sgi_interfaces=[dict(network_instance="ims", ifname="sgi")],
            driver_mode="xdp-generic",
            map_max_entries=1024,
            attach_on_start=True,
        )
    save(role, cfg)
