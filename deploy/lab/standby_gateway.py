#!/usr/bin/env python3
"""Check one IPv6 access gateway. No packets unless explicitly asked to warm it."""
import argparse
from ipaddress import IPv6Address
import json
import re
import subprocess
import sys


class Unready(Exception):
    pass


def run(*args):
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=3, text=True,
                              env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise Unready(f"{args[0]} failed or timed out") from exc


def one(*args):
    rows = json.loads(run("ip", "-j", "-6", *args))
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise Unready("expected a single matching kernel record")
    return rows[0]


def address(value):
    ip = IPv6Address(value)
    if (ip.scope_id or ip.ipv4_mapped or ip.is_multicast or ip.is_unspecified or
            ip.is_loopback or ip.is_link_local or ip.is_reserved):
        raise Unready("requires native unicast IPv6 addresses with global scope")
    return str(ip)


def path(dev, source, gateway, reference):
    # Ask for the route the host would actually choose. Do not force the
    # requested device into the query or send anything to the reference.
    iface = one("addr", "show", "dev", dev)
    flags = iface.get("flags", [])
    own = [row for row in iface["addr_info"] if row.get("local") == source]
    if (iface["ifname"] != dev or "UP" not in flags or "LOWER_UP" not in flags or
            "NOARP" in flags or "POINTOPOINT" in flags or len(own) != 1 or
            own[0]["scope"] != "global" or
            any(own[0].get(k) for k in ("tentative", "dadfailed", "deprecated", "temporary"))):
        raise Unready("stable source address or suitable link missing")
    for dest, via in ((gateway, None), (reference, gateway)):
        route = one("route", "get", dest, "from", source)
        if (route.get("dev") != dev or route.get("type", "unicast") != "unicast" or
                route.get("gateway") != via or
                any(k in route for k in ("encap", "multipath", "nhid", "via"))):
            raise Unready("unexpected route or next hop")


def check(dev, source, gateway, reference, warm=False):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", dev):
        raise Unready("invalid interface")
    source, gateway, reference = map(address, (source, gateway, reference))
    if len({source, gateway, reference}) != 3:
        raise Unready("source, gateway and route reference must be distinct")
    path(dev, source, gateway, reference)
    if warm:
        # One echo to an explicitly supplied, directly connected router.
        # Fixed source, hop limit one, numeric output and a bounded deadline.
        run("ping", "-6", "-n", "-B", "-I", source, "-t", "1", "-w", "2", "-c", "1", gateway)
        path(dev, source, gateway, reference)
    neighbour = one("neigh", "show", "to", gateway, "dev", dev)
    mac = neighbour.get("lladdr", "")
    if (neighbour.get("dst") != gateway or neighbour.get("dev", dev) != dev or
            neighbour.get("state") != ["REACHABLE"] or
            not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) or
            int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00"):
        raise Unready("no recent dynamic gateway confirmation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--source", required=True, help="stable, node-specific address")
    parser.add_argument("--gateway", required=True, help="operator-controlled access router")
    parser.add_argument("--reference", required=True, help="route lookup only, never contacted")
    parser.add_argument("--warm", action="store_true", help="send one echo to the gateway")
    args = parser.parse_args()
    try:
        check(args.interface, args.source, args.gateway, args.reference, args.warm)
    except Unready as err:
        print(f"Gateway unconfirmed ({err})", file=sys.stderr)
        return 1
    except (KeyError, TypeError, AttributeError, ValueError):
        print("Gateway unconfirmed (invalid input or kernel report)", file=sys.stderr)
        return 1
    print("IPv6 gateway neighbour reachable")
    return 0


if __name__ == "__main__":
    sys.exit(main())
