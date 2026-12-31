#!/usr/bin/env python3
"""Exercise two trusted local IMS builds in a disposable loopback-only lab."""
import argparse
import hashlib
import http.client
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time


CONFIG = """node: {name: ims, site: offline}
ims:
  domain: ims.mnc001.mcc001.3gppnetwork.org
  mcc: "001"
  mnc: "01"
  country_code: "44"
listeners:
  - {name: p, proto: udp, address: "127.0.0.1:5060"}
  - {name: i, proto: udp, address: "127.0.0.1:4060"}
  - {name: s, proto: udp, address: "127.0.0.1:6060"}
diameter:
  peers:
    - host: hss.example.invalid
      realm: ims.mnc001.mcc001.3gppnetwork.org
      address: "127.0.0.8:3868"
      transport: tcp
      applications: [Cx]
pcscf: {enabled: true, listeners: [p], media: builtin}
icscf: {enabled: true, listeners: [i]}
scscf: {enabled: true, listeners: [s]}
http: {listen: "127.0.0.1:19080"}
data: {dir: ./state}
media:
  builtin: {address: "127.0.0.1", port_min: 30000, port_max: 30099}
trace: {sms_bodies: false}
"""
OPTIONS = """OPTIONS sip:127.0.0.1:5060 SIP/2.0
Via: SIP/2.0/UDP 127.0.0.1:{port};branch=z9hG4bK{nonce};rport
From: <sip:monitor@ims.example.invalid>;tag={nonce}
To: <sip:127.0.0.1:5060>
Call-ID: {nonce}@lab
CSeq: 1 OPTIONS
Max-Forwards: 1
Content-Length: 0

"""


def status(path):
    conn = http.client.HTTPConnection("127.0.0.1", 19080, timeout=2)
    try:
        conn.request("GET", path)
        reply = conn.getresponse()
        reply.read()
        return reply.status
    finally:
        conn.close()


def options():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(("127.0.0.1", 0))
        client.settimeout(3)
        target = ("127.0.0.1", 5060)
        nonce = secrets.token_hex(8)
        message = OPTIONS.format(port=client.getsockname()[1], nonce=nonce)
        client.sendto(message.replace("\n", "\r\n").encode(), target)
        answer, source = client.recvfrom(8192)
        if (source != target or not answer.startswith(b"SIP/2.0 200 ") or
                (nonce + "@lab").encode() not in answer):
            raise ValueError("incorrect SIP OPTIONS response")


def files(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("unexpected symlink")
        digest = None
        if path.is_file():
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
        result[str(path.relative_to(root))] = (path.stat().st_mode, digest)
    return result


def exercise(binary, root, label, env):
    cmd = [binary, "-config", "lab.yaml"]
    ok = subprocess.run([*cmd, "-check"], cwd=root, env=env, capture_output=True, timeout=10)
    if ok.returncode:
        raise RuntimeError(f"{label} refused the offline configuration")
    bad = subprocess.run([binary, "-config", "unsafe.yaml", "-check"], cwd=root,
                         env=env, capture_output=True, timeout=10)
    if bad.returncode != 2 or b"configuration invalid" not in bad.stderr:
        raise RuntimeError(f"{label} failed the message privacy check")
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and process.poll() is None:
                try:
                    if status("/readyz") == 200:
                        break
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(0.15)
            else:
                raise RuntimeError(f"{label} failed to start")
            results = [status(p) for p in ("/healthz", "/readyz", "/readyz?diameter=1")]
            if results != [200, 200, 503]:
                raise RuntimeError(f"{label} dependency checks {results}")
            options()
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
        if process.returncode:
            raise RuntimeError(f"{label} exit {process.returncode}")
    if (root / "lab.yaml").read_text() != CONFIG or (root / "lab.yaml").stat().st_mode & 0o077:
        raise RuntimeError("configuration contents or permissions changed")
    print(f"{label} validated settings, privacy pin enforced, health=200 ready=200 "
          "strict-Cx=503 SIP-OPTIONS=200 graceful-stop=yes")


def rehearse(old, candidate):
    if os.geteuid() == 0 or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise SystemExit("Use a non-root UID in a disposable loopback-only network namespace.")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "TMPDIR": tmp,
               "HIMS_ADMIN_PASSWORD": secrets.token_hex(24),
               "HYPERION_REQUIRE_SMS_PRIVACY": "1", "GOMAXPROCS": "2"}
        for name, config in (("lab.yaml", CONFIG), ("unsafe.yaml", CONFIG.replace(
                "sms_bodies: false", "sms_bodies: true"))):
            path = root / name
            path.write_text(config)
            path.chmod(0o600)
        state, backup = root / "state", root / "before"
        exercise(old, root, "previous", env)
        manifest = files(state)
        if not manifest:
            raise RuntimeError("missing initial state")
        shutil.copytree(state, backup)
        if files(backup) != manifest:
            raise RuntimeError("backup mismatch")
        exercise(candidate, root, "upgrade", env)
        state.rename(root / "after")
        shutil.copytree(backup, state)
        if files(state) != manifest:
            raise RuntimeError("restored contents or modes differ")
        exercise(old, root, "rollback-on-restored-state", env)
        print(f"Verified {len(manifest)} initial state entries by path, mode and file hash.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("old", type=Path)
    cli.add_argument("candidate", type=Path)
    args = cli.parse_args()
    rehearse(args.old.resolve(strict=True), args.candidate.resolve(strict=True))
