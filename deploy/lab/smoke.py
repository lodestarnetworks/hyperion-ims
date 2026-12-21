"""Run the isolated lab created by smoke.sh."""

import json
import os
import secrets
import subprocess as sp
import sys
import time
from pathlib import Path
from urllib.request import urlopen

import yaml

LAB = Path(__file__).resolve().parent
BASE = LAB.parents[2]
BIN = Path.cwd() / "bin"
VOICE = sys.argv[1:] == ["--qci1"]
EPC = VOICE or sys.argv[1:] == ["--epc"]
PCSCF = "10.77.0.60"
children = []


def ip(*args):
    sp.run(["ip", *args], check=True)


def start(name, *args, env=None):
    with open(name + ".log", "wb") as log:
        proc = sp.Popen([BIN / name, *args], stdout=log, stderr=sp.STDOUT, env=env)
    children.append((proc, name))


def check():
    for proc, name in children:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited with {proc.returncode}")


def wait_for(label, test):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        check()
        try:
            if test():
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError("Timed out waiting for " + label)


def read(url):
    with urlopen(url, timeout=1) as r:
        return r.read().decode()


def cfg(name, data):
    path = Path(name + ".yaml")
    path.write_text(yaml.safe_dump(data))
    return path


def load(path):
    return yaml.safe_load(path.read_text())


def core():
    if (
        len(sp.check_output(["ip", "-o", "link"]).splitlines()) != 1
        or not (BIN / "hyperion-ims").is_file()
    ):
        sys.exit("Use deploy/lab/smoke.sh to create a fresh network namespace")
    ip("link", "set", "lo", "up")
    hss = load(LAB / "hss.yaml")
    ims = load(LAB / "ims.yaml")
    if EPC:
        for host in [2, 3, 30, 31, 32, 33, 40, 41, 60]:
            ip("addr", "add", f"10.77.0.{host}/32", "dev", "lo")
        hss["diameter"]["peers"].append(
            {
                "host": "mme.localdomain",
                "applications": ["S6a"],
                "members": ["lodestar"],
            }
        )
        ims["listeners"][0]["address"] = PCSCF + ":5060"
        ims["media"]["builtin"]["address"] = PCSCF
    if VOICE:
        realm = hss["diameter"]["origin_realm"]
        hss["pcrf"] = {"enabled": True}
        hss["diameter"]["peers"].extend(
            [
                {
                    "host": "pgw." + realm,
                    "applications": ["Gx"],
                    "members": ["lodestar"],
                },
                {
                    "host": "pcscf." + realm,
                    "applications": ["Rx"],
                    "members": ["lodestar"],
                },
            ]
        )
        ims["pcscf"]["rx"] = {
            "enabled": True,
            "pcrf_realm": realm,
            "charging_id": False,
        }
        ims["diameter"]["peers"][0]["applications"].append("Rx")
    Path("data").mkdir()
    Path("data/master.key").write_bytes(
        sp.check_output([BIN / "hyperion-hss", "keygen"])
    )
    start("hyperion-hss", "-config", cfg("hss", hss), "-seed-demo")
    wait_for(
        "HSS",
        lambda: json.loads(read("http://127.0.0.8:18080/readyz"))["ready"] == "ok",
    )
    args = ["-config", cfg("ims", ims)]
    env = {**os.environ, "HIMS_ADMIN_PASSWORD": secrets.token_hex(24)}
    sp.run([BIN / "hyperion-ims", *args, "-check"], env=env, check=True)
    start("hyperion-ims", *args, env=env)
    wait_for("IMS", lambda: read("http://127.0.0.1:19080/readyz").strip() == "ready")
    wait_for(
        "Cx peers",
        lambda: all(
            f'ims_diameter_open_peers{{function="{fn}"}} 1'
            in read("http://127.0.0.1:19080/metrics")
            for fn in (("icscf", "scscf", "pcscf") if VOICE else ("icscf", "scscf"))
        ),
    )
    print("IMS and HSS are ready. Both Cx peers are connected.", flush=True)
    return hss["diameter"]


def exercise_epc(diameter):
    for role in ["pgw-u", "pgw-c", "sgw-u", "sgw-c"]:
        data = load(BASE / f"hyperion-sgw-pgw/configs/single-host/{role}.yaml")
        if role.startswith("pgw"):
            data["apn"] = "ims"
        if role == "pgw-c":
            data["pcscf_ipv4"] = [PCSCF]
            if VOICE:
                realm = diameter["origin_realm"]
                data["gx_dedicated_rules"] = True
                data["state_file"] = str(Path.cwd() / "pgw.db")
                data["gx"] = {
                    "origin_host": "pgw." + realm,
                    "origin_realm": realm,
                    "peer_host": diameter["origin_host"],
                    "peer_realm": realm,
                    "bind_ip": "10.77.0.40",
                    "peer_address": "127.0.0.8:3868",
                    "async_rule_reports": True,
                }
        start(role, "-config", cfg(role, data))
        if role.endswith("-c"):
            wait_for(
                role,
                lambda role=role: (
                    role.upper() + " started" in Path(role + ".log").read_text()
                ),
            )
    ip("addr", "add", "10.78.0.1/24", "dev", "hyperion0")
    ip("link", "set", "hyperion0", "up")
    mme = load(BASE / "hyperion-mme/docs/mme-lab.json")
    mme["network"].update(s1_addresses=["10.77.0.2"], s11_address="10.77.0.2")
    mme["diameter"]["source_address"] = "127.0.0.2"
    host, realm = diameter["origin_host"], diameter["origin_realm"]
    mme["diameter"]["peers"][0].update(host=host, realm=realm)
    mme["operators"][0].update(
        mcc="999", mnc="70", ims_voice_over_ps=True, hss_host=host, hss_realm=realm
    )
    mme["gateways"]["sgw"][0].update(address="10.77.0.30")
    mme["gateways"]["pgw"][0].update(address="10.77.0.40", apns=["ims"])
    mme["builtin_hss"] = {"enabled": False}
    mme["state_dir"] = str(Path.cwd() / "mme-state")
    Path("mme.json").write_text(json.dumps(mme, indent=2))
    start("hyperion-mme", "run", "-config", "mme.json")
    wait_for(
        "S6a peer", lambda: "diameter peer open" in Path("hyperion-mme.log").read_text()
    )
    env = {
        **os.environ,
        "IMS_PROBE": str(BIN / "hyperion-ims-probe"),
        "MIXED_EPC_LAB": "1",
        "MIXED_EPC_ECHO": str(LAB / "epc/bearer.py"),
        "IMS_DOMAIN": realm,
        "IMS_IMSI": "999700000000001",
        "IMS_SECOND_IMSI": "999700000000003",
        "IMS_MCC": "999",
        "IMS_MNC": "70",
        "IMS_APN": "ims",
        "REQUIRE_PCO": "1",
        "REQUIRE_QCI5": "1",
        "REQUIRE_NOTIFY": "1",
        "IMS_PCSCF": PCSCF,
        "IMS_RTP": "1",
        "IMS_VOICE_BEARER": "1" if VOICE else "0",
    }
    sp.run(
        [
            BIN / "radio",
            "-test.v",
            "-test.run",
            "^TestMixedEPC$",
            "-test.timeout",
            "60s",
        ],
        env=env,
        check=True,
    )


def probe(args, expected):
    result = sp.run(
        [BIN / "hyperion-ims-probe", *args],
        stdout=sp.PIPE,
        text=True,
        timeout=65,
        check=False,
    )
    print(result.stdout, flush=True)
    result.check_returncode()
    for marker in expected:
        if marker not in result.stdout:
            raise RuntimeError("Missing probe result " + marker)


def verify():
    metrics = read("http://127.0.0.1:19080/metrics").splitlines()
    for command in ("UAR", "MAR", "SAR", "LIR"):
        matches = [
            line
            for line in metrics
            if line.startswith(
                f'ims_diameter_requests_total{{app="Cx",command="{command}",'
            )
            and any(
                f'result="{code}"' in line
                for code in ("2001", "experimental 2001", "experimental 2002")
            )
            and int(line.split()[-1]) > 0
        ]
        if not matches:
            raise RuntimeError("Missing successful Cx " + command)
        print(*matches, sep="\n")
    if VOICE:
        for command in ("AAR", "STR"):
            entry = f'ims_diameter_requests_total{{app="Rx",command="{command}",result="2001"}} 2'
            if entry not in metrics:
                raise RuntimeError(
                    "Expected successful Rx " + command + " for both phones"
                )
            print(entry)
    for marker in [
        'ims_auth_total{result="challenge"} 4',
        'ims_auth_total{result="success"} 4',
        'ims_calls{state="live"} 0',
        "ims_media_relay_sessions 0",
    ]:
        if marker not in metrics:
            raise RuntimeError("Missing metric " + marker)
        print(marker)
    check()


try:
    diameter = core()
    if EPC:
        exercise_epc(diameter)
    else:
        probe(
            ["register", "-deregister"],
            ["REGISTERED", "SUBSCRIBE reg: 200", "NOTIFY received: 1", "DEREGISTERED"],
        )
        probe(
            ["call", "-rtp"],
            [
                "ANSWERED",
                "RTP: 10 PCMA packets verified in each direction",
                "BYE: 200",
                "MESSAGE: 200",
                "callee received 1",
            ],
        )
    verify()
except Exception:
    for _, name in children:
        print(
            name,
            *Path(name + ".log").read_text(errors="replace").splitlines()[-10:],
            sep="\n",
            file=sys.stderr,
        )
    raise
finally:
    for proc, _ in reversed(children):
        if proc.poll() is None:
            proc.terminate()
    for proc, _ in reversed(children):
        try:
            proc.wait(4)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()
