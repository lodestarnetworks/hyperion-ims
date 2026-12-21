#!/usr/bin/env python3
"""Carry the test UEs' IPv4 packets across the assigned S1-U tunnels in an isolated EPC lab."""

import fcntl
import ipaddress
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import time

if os.getenv("MIXED_EPC_LAB") != "1" or len(sys.argv) not in (6, 11):
    sys.exit("Run under the isolated EPC fixture with one or two assigned bearers")

pcscf = os.getenv("IMS_PCSCF", "198.18.0.1")
if not hasattr(os, "unshare"):
    sys.exit("The EPC test requires Python 3.12 or newer on Linux.")
if not ipaddress.ip_address(pcscf).is_private:
    sys.exit("Use a private or benchmarking P-CSCF address inside the lab.")
probe = os.environ["IMS_PROBE"]
domain = os.getenv("IMS_DOMAIN", "ims.mnc001.mcc001.3gppnetwork.org")
imsi = os.getenv("IMS_IMSI", "001010000000001")
ues = {}
for i in range(1, len(sys.argv), 5):
    enb, sgw, ul, dl, ue = sys.argv[i : i + 5]
    ues[socket.inet_aton(ue)] = (sgw, int(ul), int(dl))
if enb != "10.77.0.3" or any(
    not ipaddress.ip_address(v[0]).is_private for v in ues.values()
):
    sys.exit("Lab eNodeB and SGW addresses required")
if len(ues) == 1 and len(sys.argv) == 11:
    sys.exit("UE addresses overlap")
outer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
outer.bind((enb, 2152))
# The outer socket remains in the EPC namespace. Only the synthetic UEs use the new one.
os.unshare(os.CLONE_NEWNET)
tun = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH", b"ue0", 0x1001))


def ip(*args):
    subprocess.run(["ip", *args], check=True)


ip("link", "set", "lo", "up")
ip("link", "set", "ue0", "mtu", "1400", "up")
addresses = [socket.inet_ntoa(addr) for addr in ues]
for addr in addresses:
    ip("addr", "add", addr + "/32", "dev", "ue0")
ip("route", "add", pcscf + "/32", "dev", "ue0")


def inner(buf):
    if len(buf) < 28 or buf[1] != 255 or (buf[0] & 0xF0) != 0x30:
        return b""
    p = 8
    if buf[0] & 7:
        p = 12
        more = buf[11] if buf[0] & 4 else 0
        while more:
            if p >= len(buf) or buf[p] == 0 or p + 4 * buf[p] > len(buf):
                return b""
            p += 4 * buf[p]
            more = buf[p - 1]
    return buf[p:]


voice_dir = os.environ.get("VOICE_TUNNELS")
voice = {}
voice_counts = {k: [0, 0] for k in ues}


def tunnel(pkt, key, downlink):
    # This lab places the PCMA relay on UDP 30000-39999 at the P-CSCF.
    # Other traffic stays on the default IMS bearer.
    if not voice_dir or pkt[9] != 17 or (pkt[6] & 31) or pkt[7]:
        return ues[key]
    pos = (pkt[0] & 15) * 4 + (0 if downlink else 2)
    port = int.from_bytes(pkt[pos : pos + 2], "big")
    if not 30000 <= port <= 39999:
        return ues[key]
    if len(voice) != len(ues):
        # The P-CSCF requests QoS asynchronously. Hold the first test
        # packet until the simulated eNodeB has accepted both bearers.
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            for ip in ues:
                path = Path(voice_dir) / socket.inet_ntoa(ip)
                if ip not in voice and path.exists():
                    addr, up, down = path.read_text().split()
                    if not ipaddress.ip_address(addr).is_private:
                        sys.exit("Expected a lab address for the dedicated SGW-U")
                    voice[ip] = (addr, int(up), int(down))
                    if voice[ip][1] == ues[ip][1] or voice[ip][2] == ues[ip][2]:
                        sys.exit("Dedicated tunnel overlaps default bearer")
            if len(voice) == len(ues):
                time.sleep(0.05)
                break
            time.sleep(0.005)
        else:
            sys.exit("Missing dedicated voice tunnel assignments")
    voice_counts[key][int(downlink)] += 1
    return voice[key]


def run(args, checks):
    participants = list(ues)[: 1 if args[0] == "register" else 2]
    totals = {key: [0, 0] for key in participants}
    deadline = time.monotonic() + 30
    with subprocess.Popen(
        [probe, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    ) as p:
        try:
            while p.poll() is None and time.monotonic() < deadline:
                for fd in select.select([tun, outer], [], [], 0.05)[0]:
                    if fd == tun:
                        pkt = os.read(tun, 65535)
                        key = pkt[12:16]
                        if key not in totals or pkt[16:20] != socket.inet_aton(pcscf):
                            continue
                        sgw, ul, dl = tunnel(pkt, key, False)
                        outer.sendto(
                            struct.pack("!BBHI", 0x30, 255, len(pkt), ul) + pkt,
                            (sgw, 2152),
                        )
                        totals[key][0] += 1
                    else:
                        buf, peer = outer.recvfrom(65535)
                        pkt = inner(buf)
                        key = pkt[16:20]
                        if key not in totals or pkt[12:16] != socket.inet_aton(pcscf):
                            continue
                        sgw, ul, dl = tunnel(pkt, key, True)
                        if peer[0] != sgw or int.from_bytes(buf[4:8], "big") != dl:
                            continue
                        os.write(tun, pkt)
                        totals[key][1] += 1
        finally:
            if p.poll() is None:
                p.kill()
            output = p.communicate()[0].decode()
            print(output, flush=True)
            for key, (up, down) in totals.items():
                print(
                    f"{socket.inet_ntoa(key)} S1-U packets uplink={up} downlink={down}",
                    flush=True,
                )
        if (
            p.returncode
            or not all(c in output for c in checks)
            or not all(min(count) > 0 for count in totals.values())
        ):
            sys.exit(f"{args[0]} via S1-U failed")


common = ["-pcscf", pcscf + ":5060", "-domain", domain, "-local", addresses[0] + ":0"]
run(
    ["register", *common, "-imsi", imsi, "-deregister"],
    ["REGISTERED", "SUBSCRIBE reg: 200", "DEREGISTERED"]
    + (["NOTIFY received: 1"] if os.getenv("REQUIRE_NOTIFY") == "1" else []),
)
if len(ues) == 2:
    optional = ["-rtp"] if os.getenv("IMS_RTP") == "1" else []
    run(
        [
            "call",
            *common,
            "-local-b",
            addresses[1] + ":0",
            "-a",
            imsi,
            "-b",
            os.environ["IMS_SECOND_IMSI"],
            "-to",
            os.getenv("IMS_TO", "tel:+447700900003"),
            *optional,
        ],
        ["ANSWERED", "BYE: 200", "MESSAGE: 200", "callee received 1"]
        + (["RTP: 10 PCMA packets verified in each direction"] if optional else []),
    )

if voice_dir:
    for key, (up, down) in voice_counts.items():
        print(f"{socket.inet_ntoa(key)} dedicated packets uplink={up} downlink={down}")
        if (up, down) != (10, 10):
            sys.exit("Expected ten packets each way on each dedicated bearer")
