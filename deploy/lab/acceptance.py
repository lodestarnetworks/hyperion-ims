#!/usr/bin/env python3
"""Create and check an offline handset and interconnect evidence register."""
import argparse
import collections
import csv
import datetime
import pathlib
import re
import sys

FAMILIES = ("iphone", "galaxy", "pixel")
ACCESS = ("volte", "vowifi", "vonr")
DIRECTION = ("outgoing", "incoming")
# The labels group cases for operator review. No clause-level certification
# or assumption that every combination is supported is implied.
VOICE = (
    "protected-udp", "protected-tcp", "refresh-half-life", "after-idle",
    "two-way-audio", "hold-resume", "dtmf", "transfer", "forwarding",
    "call-waiting", "voicemail", "missed-call-notice", "hangup-redial",
    "amr-wb", "evs", "pcma", "secure-media", "nat", "ipv4", "ipv6",
    "transcoding", "speech-quality", "roaming", "policy-release",
)
MESSAGE = ("mobile-sms", "delivery-report", "sender-alias", "retry-deduplication")
TRUNK = (
    "ported-number", "uk-normalisation", "presentation", "withholding",
    "forwarded-identity", "refused-destination", "early-media",
    "backup-route", "preferred-route-return", "saturation",
)
FIELDS = ("case", "family", "access", "direction", "scenario", "required_evidence",
          "result", "equipment_ref", "profile_ref", "trace_ref", "media_ref",
          "partner_ref", "review_ref", "run_utc", "reason_ref")
# Only aliases for controlled evidence stores. Never embed customer data,
# phone numbers, file locations, credentials or raw SIP in this inventory.
REF = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
MEDIA = {"two-way-audio", "hold-resume", "transfer", "after-idle",
         "amr-wb", "evs", "pcma", "secure-media", "ipv4", "ipv6",
         "transcoding", "speech-quality", "policy-release", "handover",
         "early-media", "backup-route", "preferred-route-return"}


def template():
    def entry(family, access, direction, scenario, proof):
        parts = (family, access, direction, scenario)
        return dict(zip(FIELDS, (".".join(parts), *parts, proof, "pending")))

    for family in FAMILIES:
        for access in ACCESS:
            for direction in DIRECTION:
                for case in VOICE:
                    yield entry(family, access, direction, case, "handset.radio.core")
                for case in MESSAGE:
                    yield entry(family, access, direction, case, "handset.radio.smsc")
                for dest in ACCESS:
                    if access != dest:
                        yield entry(family, access + "-to-" + dest, direction,
                                    "handover", "handset.radio.core")
    for peer in ("peer-a", "peer-b"):
        for direction in DIRECTION:
            for case in TRUNK:
                yield entry("interconnect", peer, direction, case, "peer.core")


def create(path):
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(template())


def check(path):
    expected = {row["case"]: row for row in template()}
    counts = collections.Counter()
    if path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError("register is too large")
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.DictReader(stream, strict=True)
        if tuple(rows.fieldnames or ()) != FIELDS:
            raise ValueError("wrong columns")
        for index, row in enumerate(rows, 2):
            prefix = f"row {index}"
            base = expected.pop(row["case"], None)
            if (not base or None in row or None in row.values() or
                    any(row[key] != base[key] for key in FIELDS[:6])):
                raise ValueError(f"{prefix} has an unknown, altered or duplicate case")
            result = row["result"]
            if result not in ("pending", "pass", "fail", "unsupported", "blocked"):
                raise ValueError(f"{prefix} has an unknown result")
            for key in FIELDS:
                if key.endswith("_ref") and row[key]:
                    if not REF.fullmatch(row[key]) or re.search(r"[0-9]{7}", row[key]):
                        raise ValueError(f"{prefix} needs a short opaque alias in {key}")
            if row["run_utc"]:
                datetime.datetime.strptime(row["run_utc"], "%Y-%m-%dT%H:%M:%SZ")
            needed = set()
            if result != "pending":
                needed.update(("run_utc", "profile_ref", "review_ref"))
            if result in ("pass", "fail"):
                needed.update(("equipment_ref", "trace_ref"))
            if result == "pass":
                if row["scenario"] in MEDIA:
                    needed.add("media_ref")
                if row["scenario"] in MESSAGE or row["family"] == "interconnect":
                    needed.add("partner_ref")
            if result in ("fail", "blocked", "unsupported"):
                needed.add("reason_ref")
            missing = sorted(key for key in needed if not row[key])
            if missing:
                raise ValueError(f"{prefix} needs " + ", ".join(missing))
            counts[result] += 1
    if expected:
        raise ValueError(f"{len(expected)} missing cases")
    return counts


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("create", "check", "gate"))
    cli.add_argument("path", type=pathlib.Path)
    args = cli.parse_args()
    try:
        if args.action == "create":
            create(args.path)
        counts = check(args.path)
    except (ValueError, OSError, csv.Error) as exc:
        print(f"Invalid evidence register. {exc}", file=sys.stderr)
        return 2
    print(" ".join(f"{key}={counts[key]}" for key in
                   ("pending", "pass", "fail", "blocked", "unsupported")))
    if args.action == "gate" and counts["pass"] != sum(counts.values()):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
