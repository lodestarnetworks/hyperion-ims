"""Offline guard tests and opt-in three-process trials. See STAGED_UPGRADE.md."""
import argparse
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import staged_upgrade as trial


class GuardTests(unittest.TestCase):
    def test_refuse_root_or_external_interface_before_starting_anything(self):
        for uid, names in ((0, ["lo"]), (1001, ["lo", "eth0"]), (1001, [])):
            with mock.patch.object(os, "geteuid", return_value=uid), \
                    mock.patch.object(trial.socket, "if_nameindex", return_value=list(enumerate(names))), \
                    mock.patch.object(trial.subprocess, "Popen") as launch:
                with self.assertRaises(trial.GateError):
                    trial.require_lab()
                launch.assert_not_called()

    def test_controller_accepts_no_paths_or_arbitrary_socket_addresses(self):
        for handle in ("", "/tmp/service", "../lab", "\0other", "x" * 32, "0" * 31, "f" * 33):
            with self.assertRaises(trial.GateError):
                trial.endpoint(handle)
        address = trial.endpoint("0" * 32)
        self.assertTrue(address.startswith(b"\0hyperion-ims-lab-"))
        self.assertNotIn(b"/", address)

    def test_checkpoint_covers_state_modes_contents_and_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            with self.assertRaises(trial.GateError):
                trial.manifest(root)
            marker = state / "example"
            marker.write_text("one")
            marker.chmod(0o600)
            initial = trial.manifest(root)
            marker.chmod(0o640)
            self.assertNotEqual(initial, trial.manifest(root))
            marker.chmod(0o600)
            marker.write_text("two")
            self.assertNotEqual(initial, trial.manifest(root))
            (state / "link").symlink_to(marker)
            with self.assertRaises(ValueError):
                trial.manifest(root)


PREVIOUS = os.environ.get("HIMS_LAB_PREVIOUS")
CANDIDATE = os.environ.get("HIMS_LAB_CANDIDATE")
COMMAND = [sys.executable, "-B", str(Path(__file__).with_name("staged_upgrade.py"))]


@unittest.skipUnless(PREVIOUS and CANDIDATE, "set both HIMS_LAB_PREVIOUS and HIMS_LAB_CANDIDATE")
class FleetTests(unittest.TestCase):
    def setUp(self):
        trial.require_lab()

    def run_cli(self, *args, code=0):
        proc = subprocess.run([*COMMAND, PREVIOUS, CANDIDATE, *args], capture_output=True,
                              timeout=180, text=True)
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        return self.check_report(proc.stdout)

    def check_report(self, raw):
        report = json.loads(raw)
        self.assertEqual(report["schema"], "hyperion.staged-upgrade.v1")
        self.assertEqual(report["scope"], "disposable-loopback-only")
        self.assertTrue(report["cleanup"])
        self.assertTrue(report["preflight"])
        self.assertEqual(report["previous_sha256"], trial.digest_file(Path(PREVIOUS)))
        self.assertEqual(report["candidate_sha256"], trial.digest_file(Path(CANDIDATE)))
        self.assertNotIn("HIMS_ADMIN_PASSWORD", raw)
        self.assertNotIn("Call-ID", raw)
        for event in report["stages"]:
            numbers = [event["node"]] if event["stage"] == "rollback" else [1, 2, 3]
            self.assertEqual([check["node"] for check in event["checks"]], numbers)
            for check in event["checks"]:
                self.assertEqual([check[k] for k in ("health", "ready", "diameter_ready", "sip_options")],
                                 [200, 200, 503, 200])
        return report

    def check_rollback(self, report, changed):
        self.assertEqual(report["rolled_back"], changed[::-1])
        checkpoints = {e["node"]: e["backup_sha256"] for e in report["stages"]
                       if e["stage"] in ("canary", "promote")}
        self.assertEqual(list(checkpoints), changed)
        for event in report["stages"]:
            if event["stage"] == "rollback":
                self.assertEqual(event["restored_sha256"], checkpoints[event["node"]])
                self.assertTrue(event["passed"])
        final = report["stages"][-1]
        self.assertEqual(final["stage"], "restored")
        self.assertTrue(final["passed"])
        for check in final["checks"]:
            self.assertEqual(check["release"], "previous")
            self.assertEqual(check["generation"], 3 if check["node"] in changed else 1)

    def test_mixed_fleet_and_full_promotion(self):
        report = self.run_cli()
        self.assertEqual(report["outcome"], "promoted")
        self.assertEqual(report["promoted"], [1, 2, 3])
        self.assertEqual(report["rolled_back"], [])
        self.assertEqual([s["stage"] for s in report["stages"]],
                         ["baseline", "canary", "promote", "promote"])
        for count, event in enumerate(report["stages"]):
            self.assertTrue(event["passed"])
            self.assertEqual([c["release"] for c in event["checks"]],
                             ["candidate"] * count + ["previous"] * (3 - count))

    def test_dependency_rejection_at_canary_and_both_later_gates(self):
        for step in (1, 2, 3):
            with self.subTest(step=step):
                report = self.run_cli("--reject-at", str(step), code=1)
                self.assertEqual(report["outcome"], "rejected")
                self.assertEqual(report["attempted"], list(range(1, step + 1)))
                self.assertEqual(report["promoted"], list(range(1, step)))
                self.assertFalse(report["stages"][step]["passed"])
                self.assertIn("Diameter", report["reason"])
                self.check_rollback(report, report["attempted"])

    def test_explicit_batch_rollback(self):
        report = self.run_cli("--rollback")
        self.assertEqual(report["outcome"], "rolled_back")
        self.check_rollback(report, [1, 2, 3])

    def test_single_controller_command_and_stale_handle_refusal(self):
        with subprocess.Popen([*COMMAND, PREVIOUS, CANDIDATE, "--hold", "20"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            try:
                with selectors.DefaultSelector() as ready:
                    ready.register(process.stderr, selectors.EVENT_READ)
                    self.assertTrue(ready.select(120), "controller did not start")
                line = process.stderr.readline()
                self.assertIn(" rollback ", line)
                handle = line.split()[-1]
                command = [*COMMAND, "rollback", handle]
                request = subprocess.run(command, timeout=160, capture_output=True, text=True)
                self.assertEqual(request.returncode, 0, request.stdout + request.stderr)
                self.assertEqual(json.loads(request.stdout)["outcome"], "rolled_back")
                raw, _ = process.communicate(timeout=20)
                self.assertEqual(process.returncode, 0, raw)
                self.assertNotIn(handle, raw)
                self.check_rollback(self.check_report(raw), [1, 2, 3])
                stale = subprocess.run(command, timeout=5, capture_output=True)
                self.assertEqual(stale.returncode, 2)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.communicate(timeout=150)

    def test_lost_controller_rolls_back(self):
        report = self.run_cli("--hold", "1", code=1)
        self.assertEqual(report["outcome"], "rejected")
        self.check_rollback(report, [1, 2, 3])

    def test_corrupt_checkpoint_refused_without_abandoning_other_nodes(self):
        restore = trial.Node.restore

        def damage(node, event):
            if node.number == 2:
                (node.backup / "lab.yaml").write_text("changed")
            restore(node, event)

        args = argparse.Namespace(previous=Path(PREVIOUS), candidate=Path(CANDIDATE),
                                  reject_at=None, rollback=True, hold=None)
        with mock.patch.object(trial.Node, "restore", damage):
            report = trial.trial(args)
        self.assertEqual(report["outcome"], "failed")
        self.assertEqual(report["rolled_back"], [3, 1])
        damaged = next(s for s in report["stages"] if s["node"] == 2 and s["stage"] == "rollback")
        self.assertFalse(damaged["passed"])
        self.assertIn("Backup changed", damaged["error"])
        self.assertTrue(report["cleanup"])


if __name__ == "__main__":
    unittest.main()
