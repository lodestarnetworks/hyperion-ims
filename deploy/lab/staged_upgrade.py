#!/usr/bin/env python3
"""Rehearse a rolling upgrade of three disposable, isolated IMS processes."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

from upgrade_rehearsal import CONFIG, OPTIONS, files


class GateError(Exception):
    """A fixed diagnostic safe to include in the offline report."""


def diagnostic(error):
    # Never copy process logs, secrets, socket handles or local paths into a report.
    return str(error) if isinstance(error, GateError) else type(error).__name__


def require_lab():
    if (sys.platform != "linux" or os.geteuid() == 0 or
            {name for _, name in socket.if_nameindex()} != {"lo"}):
        raise GateError("Use a non-root UID in a disposable Linux loopback-only namespace")


def digest_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pin(source, target):
    if not source.is_file() or not os.access(source, os.X_OK):
        raise GateError("Expected a trusted local executable")
    shutil.copyfile(source, target)
    target.chmod(0o500)
    return digest_file(target)


def manifest(root):
    # Include the configuration, state, directory modes and every file hash.
    if (root.is_symlink() or not (root / "state").is_dir() or
            (root / "state").is_symlink() or not any((root / "state").iterdir())):
        raise GateError("Missing or unsafe synthetic state")
    entries = files(root)
    entries["."] = (root.stat().st_mode, None)
    return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()


def status(ip, path):
    conn = http.client.HTTPConnection(ip, 19080, timeout=2)
    try:
        conn.request("GET", path)
        return conn.getresponse().status
    finally:
        conn.close()


def sip_options(ip):
    nonce = secrets.token_hex(16)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(("127.0.0.1", 0))
        client.settimeout(2)
        client.connect((ip, 5060))  # Only replies from the probed listener.
        request = OPTIONS.replace("127.0.0.1:5060", f"{ip}:5060").format(
            port=client.getsockname()[1], nonce=nonce)
        client.send(request.replace("\n", "\r\n").encode())
        headers = client.recv(8192).split(b"\r\n\r\n", 1)[0].split(b"\r\n")
        ids = [h.split(b":", 1)[1].strip() for h in headers[1:]
               if h.lower().startswith(b"call-id:")]
        if not headers[0].startswith(b"SIP/2.0 200 ") or ids != [(nonce + "@lab").encode()]:
            raise GateError("Unexpected SIP OPTIONS response")
        return 200


class Node:
    def __init__(self, root, number, hashes):
        self.number = number
        self.hashes = hashes
        self.generation = 0
        self.ip = f"127.0.0.{number + 1}"
        self.home = root / f"node-{number}"
        self.live = self.home / "live"
        self.backup = self.home / "backup"
        self.live.mkdir(parents=True, mode=0o700)
        self.config = CONFIG.replace("name: ims,", f"name: ims-{number},").replace(
            "127.0.0.1", self.ip)
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(self.home), "TMPDIR": str(self.home),
                    "GOMAXPROCS": "2", "HIMS_ADMIN_PASSWORD": secrets.token_hex(24),
                    "HYPERION_REQUIRE_SMS_PRIVACY": "1"}
        self.settings = self.live / "lab.yaml"
        self.settings.write_text(self.config)
        self.settings.chmod(0o600)
        self.process = None
        self.release = None

    def preflight(self, binary):
        bad = self.home / "unsafe.yaml"
        bad.write_text(self.config.replace("sms_bodies: false", "sms_bodies: true"))
        for path, code in ((self.settings, 0), (bad, 2)):
            proc = subprocess.run([binary, "-config", path, "-check"], cwd=self.live,
                                  env=self.env, capture_output=True, timeout=10,
                                  stdin=subprocess.DEVNULL)
            if proc.returncode != code or (code and b"configuration invalid" not in proc.stderr):
                raise GateError("Configuration or message privacy check failed")

    def start(self, release):
        if self.process is not None:
            raise GateError("Refused a duplicate process")
        binary = self.home.parent / release
        if binary.is_symlink() or digest_file(binary) != self.hashes[release]:
            raise GateError("Pinned executable changed")
        self.release = release
        self.process = subprocess.Popen(
            [binary, "-config", "lab.yaml"], cwd=self.live, env=self.env, start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.generation += 1
        deadline = time.monotonic() + 15
        while self.process.poll() is None and time.monotonic() < deadline:
            try:
                if status(self.ip, "/readyz") == 200:
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.1)
        raise GateError(f"Node {self.number} failed to start")

    def stop(self):
        proc = self.process
        if proc is None:
            return
        graceful = proc.poll() is None
        if graceful:
            proc.terminate()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                graceful = False
                proc.kill()
                proc.wait()
        self.process = None
        if not graceful or proc.returncode:
            raise GateError(f"Node {self.number} did not shut down cleanly")

    def probe(self, checks):
        row = {"node": self.number, "release": self.release, "generation": self.generation}
        checks.append(row)
        if self.process is None or self.process.poll() is not None:
            raise GateError(f"Node {self.number} stopped unexpectedly")
        row["health"] = status(self.ip, "/healthz")
        row["ready"] = status(self.ip, "/readyz")
        row["diameter_ready"] = status(self.ip, "/readyz?diameter=1")
        row["sip_options"] = sip_options(self.ip)
        if (self.process.poll() is not None or self.settings.is_symlink() or
                self.settings.read_text() != self.config or self.settings.stat().st_mode & 0o077 or
                (row["health"], row["ready"], row["diameter_ready"]) != (200, 200, 503)):
            raise GateError(f"Node {self.number} failed its service or settings gate")

    def checkpoint(self):
        self.stop()
        digest = manifest(self.live)
        try:
            shutil.copytree(self.live, self.backup, symlinks=True)
            if manifest(self.backup) != digest:
                raise GateError("Backup mismatch")
        except Exception:
            # No candidate touched this node. Rejoin the previous fleet.
            self.start("previous")
            raise
        return digest

    def restore(self, stage):
        try:
            self.stop()
        except GateError as error:
            # A failed candidate may have exited before the gate noticed.
            stage["candidate_stop"] = diagnostic(error)
        if manifest(self.backup) != stage["backup_sha256"]:
            raise GateError("Backup changed before rollback")
        self.live.rename(self.home / "discarded")
        shutil.copytree(self.backup, self.live, symlinks=True)
        stage["restored_sha256"] = manifest(self.live)
        if stage["restored_sha256"] != stage["backup_sha256"]:
            raise GateError("Restored state mismatch")
        self.start("previous")


def endpoint(handle):
    # Linux abstract sockets belong to this network namespace. No pathname,
    # arbitrary endpoint, process ID or binary is accepted from a controller.
    if not re.fullmatch("[0-9a-f]{32}", handle):
        raise GateError("Invalid trial handle")
    return b"\0hyperion-ims-lab-" + hashlib.sha256(handle.encode()).hexdigest().encode()


def same_owner(conn):
    cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", cred)[1] == os.geteuid()


def request_rollback(handle):
    require_lab()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(150)
        client.connect(endpoint(handle))
        if not same_owner(client):
            raise GateError("Wrong controller owner")
        client.sendall(b"rollback " + handle.encode())
        if client.recv(64) != b"rolled_back":
            raise GateError("Rollback did not complete")


def await_rollback(seconds):
    handle = secrets.token_hex(16)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.bind(endpoint(handle))
        server.listen(1)
        print(f"Run in this namespace: python3 -B deploy/lab/staged_upgrade.py rollback {handle}",
              file=sys.stderr, flush=True)
        deadline = time.monotonic() + seconds
        while not interrupted and time.monotonic() < deadline:
            server.settimeout(1)
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            conn.settimeout(1)
            try:
                if same_owner(conn) and conn.recv(64) == b"rollback " + handle.encode():
                    return conn
            except OSError:
                pass
            conn.close()
    raise GateError("Rollback window ended without a request")


def stage(report, name, number=0):
    event = {"stage": name, "node": number, "checks": [], "passed": False}
    report["stages"].append(event)
    return event


def gate(nodes, event, strict_node=None):
    for node in nodes:
        node.probe(event["checks"])
    if strict_node and event["checks"][strict_node - 1]["diameter_ready"] != 200:
        raise GateError(f"Node {strict_node} required an online Diameter peer")
    if interrupted and event["stage"] not in ("rollback", "restored"):
        raise GateError("Interrupted")
    event["passed"] = True


def restore_all(nodes, changed, report):
    # Always attempt every changed node, including the rejected candidate.
    for node, digest in reversed(changed):
        event = stage(report, "rollback", node.number)
        event["backup_sha256"] = digest
        try:
            node.restore(event)
            gate([node], event)
            report["rolled_back"].append(node.number)
        except Exception as error:
            event["error"] = diagnostic(error)
    gate(nodes, stage(report, "restored"))
    if len(report["rolled_back"]) != len(changed):
        raise GateError("Not all checkpoints could be restored")


def run_trial(args, nodes, report, clients):
    changed = []
    try:
        event = stage(report, "baseline")
        for node in nodes:
            node.start("previous")
        gate(nodes, event)
        for node in nodes:
            event = stage(report, "canary" if node.number == 1 else "promote", node.number)
            digest = node.checkpoint()
            changed.append((node, digest))
            event["backup_sha256"] = digest
            report["attempted"].append(node.number)
            node.start("candidate")
            gate(nodes, event, args.reject_at if node.number == args.reject_at else None)
            report["promoted"].append(node.number)
        if args.hold:
            clients.append(await_rollback(args.hold))
        elif not args.rollback:
            report["outcome"] = "promoted"
            return
    except Exception as error:
        if not changed:
            raise
        report["reason"] = diagnostic(error)
    restore_all(nodes, changed, report)
    report["outcome"] = "rejected" if "reason" in report else "rolled_back"


def trial(args):
    report = {"schema": "hyperion.staged-upgrade.v1", "scope": "disposable-loopback-only",
              "outcome": "failed", "attempted": [], "promoted": [], "rolled_back": [],
              "stages": [], "cleanup": False, "reject_at": args.reject_at}
    failures = []
    clients = []
    root = None
    try:
        require_lab()
        with tempfile.TemporaryDirectory(prefix="hyperion-ims-lab-") as tmp:
            root = Path(tmp)
            report["previous_sha256"] = pin(args.previous, root / "previous")
            report["candidate_sha256"] = pin(args.candidate, root / "candidate")
            if report["previous_sha256"] == report["candidate_sha256"]:
                raise GateError("Use two different builds")
            hashes = {name: report[name + "_sha256"] for name in ("previous", "candidate")}
            nodes = [Node(root, i, hashes) for i in (1, 2, 3)]
            for release in ("previous", "candidate"):
                nodes[0].preflight(root / release)
            report["preflight"] = True
            try:
                run_trial(args, nodes, report, clients)
            finally:
                for node in nodes:
                    try:
                        node.stop()
                    except Exception as error:
                        failures.append(diagnostic(error))
        if failures:
            raise GateError("Unclean fleet shutdown")
    except Exception as error:
        report.update(outcome="failed", error=diagnostic(error))
    report["cleanup"] = root is not None and not root.exists() and not failures
    if failures:
        report["cleanup_errors"] = failures
    for client in clients:
        with client:
            try:
                client.sendall(report["outcome"].encode())
            except OSError:
                report["controller_disconnected"] = True
    return report


interrupted = False


def interrupt(*_):
    # Defer cancellation until after subprocess ownership has been recorded.
    global interrupted
    interrupted = True


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    if sys.argv[1:2] == ["rollback"]:
        cli.add_argument("action")
        cli.add_argument("handle")
        args = cli.parse_args()
        try:
            request_rollback(args.handle)
        except Exception as error:
            print(json.dumps({"outcome": "failed", "error": diagnostic(error)}))
            return 2
        print(json.dumps({"outcome": "rolled_back"}))
        return 0
    cli.add_argument("previous", type=Path)
    cli.add_argument("candidate", type=Path)
    action = cli.add_mutually_exclusive_group()
    action.add_argument("--rollback", action="store_true", help="undo all three upgrades")
    action.add_argument("--reject-at", type=int, choices=(1, 2, 3),
                        help="require online Diameter at this step, forcing a real 503 rejection")
    action.add_argument("--hold", type=int, help="wait 1–600 seconds for rollback HANDLE")
    args = cli.parse_args()
    if args.hold is not None and not 1 <= args.hold <= 600:
        cli.error("--hold requires 1–600 seconds")
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    report = trial(args)
    print(json.dumps(report, indent=2))
    return {"failed": 2, "rejected": 1}.get(report["outcome"], 0)


if __name__ == "__main__":
    sys.exit(main())
