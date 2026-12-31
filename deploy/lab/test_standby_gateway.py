"""Offline checks only. Every system command is simulated."""
import json
import subprocess
import unittest
from unittest.mock import patch

import standby_gateway as gateway


class GatewayTest(unittest.TestCase):
    dev = "edge-b"
    source, via, ref = "2001:db8:94::2", "2001:db8:94::1", "2001:db8:92::41"

    def setUp(self):
        self.own = {"local": self.source, "scope": "global"}
        self.iface = {"ifname": self.dev, "flags": ["UP", "LOWER_UP"], "addr_info": [self.own]}
        self.direct = {"dev": self.dev}
        self.route = {"dev": self.dev, "gateway": self.via}
        self.neigh = {"dst": self.via, "dev": self.dev, "state": ["REACHABLE"],
                      "lladdr": "02:92:00:00:00:21"}
        self.echoes = []
        mocked = patch.object(gateway, "run", side_effect=self.command)
        self.run_mock = mocked.start()
        self.addCleanup(mocked.stop)

    def command(self, *args):
        if args[0] == "ping":
            self.echoes.append(args)
            return ""
        self.assertEqual(args[:3], ("ip", "-j", "-6"))
        return json.dumps([{
            ("addr", "show", "dev", self.dev): self.iface,
            ("route", "get", self.via, "from", self.source): self.direct,
            ("route", "get", self.ref, "from", self.source): self.route,
            ("neigh", "show", "to", self.via, "dev", self.dev): self.neigh
        }[args[3:]]])

    def check(self, warm=False):
        gateway.check(self.dev, self.source, self.via, self.ref, warm)

    def test_default_is_passive(self):
        self.check()
        self.assertEqual(self.echoes, [])

    def test_one_echo_to_router_only(self):
        self.check(True)
        self.assertEqual(self.echoes, [("ping", "-6", "-n", "-B", "-I", self.source,
                                      "-t", "1", "-w", "2", "-c", "1", self.via)])
        self.assertEqual(self.run_mock.call_count, 8)

    def test_no_echo_when_pin_is_wrong(self):
        for row, data in ((self.direct, {"gateway": self.ref}), (self.direct, {"dev": "other"}),
                          (self.route, {"gateway": None}), (self.route, {"type": "blackhole"}),
                          (self.route, {"gateway": self.source}), (self.route, {"multipath": []}),
                          (self.own, {"dadfailed": True}), (self.own, {"tentative": True}),
                          (self.own, {"temporary": True}), (self.iface, {"flags": ["UP"]})):
            with patch.dict(row, data), self.assertRaises(gateway.Unready):
                self.check(True)
        self.assertEqual(self.echoes, [])

    def test_changed_after_echo(self):
        def changed(*args):
            if args[0] == "ping":
                self.route["dev"] = "other"
            return self.command(*args)
        self.run_mock.side_effect = changed
        with self.assertRaises(gateway.Unready):
            self.check(True)
        self.assertEqual(len(self.echoes), 1)

    def test_unconfirmed_neighbour(self):
        for data in ({"state": [name]} for name in ("INCOMPLETE", "STALE", "FAILED", "PERMANENT", "DELAY")):
            with patch.dict(self.neigh, data), self.assertRaises(gateway.Unready):
                self.check()
        for data in ({"lladdr": "00:00:00:00:00:00"}, {"lladdr": "ff:ff:ff:ff:ff:ff"},
                     {"dst": self.ref}, {"dev": "other"}):
            with patch.dict(self.neigh, data), self.assertRaises(gateway.Unready):
                self.check()
        self.assertEqual(self.echoes, [])

    def test_invalid_arguments(self):
        for address in ("::", "::1", "fe80::1", "ff02::1", "::ffff:192.0.2.1",
                        "example.org", self.source, self.ref, self.via + "%eth0"):
            with self.assertRaises((ValueError, gateway.Unready)):
                gateway.check(self.dev, self.source, address, self.ref, True)
        with self.assertRaises(gateway.Unready):
            gateway.check("-a", self.source, self.via, self.ref, True)
        self.run_mock.assert_not_called()

    def test_empty_and_ambiguous_routes(self):
        for value in ("[]", "[{},{}]", "null", "[true]"):
            self.run_mock.side_effect = None
            self.run_mock.return_value = value
            with self.assertRaises(gateway.Unready):
                self.check(True)


class CommandTest(unittest.TestCase):
    def test_command_timeout(self):
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("ip", 3)):
            with self.assertRaises(gateway.Unready):
                gateway.run("ip")
