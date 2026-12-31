"""Offline regression tests for the acceptance register."""
import csv
import pathlib
import tempfile
import unittest

import acceptance


class RegisterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = pathlib.Path(tmp.name) / "results.csv"
        acceptance.create(self.path)

    def update(self, change):
        with self.path.open(newline="") as f:
            rows = list(csv.DictReader(f))
        change(rows)
        with self.path.open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=acceptance.FIELDS)
            writer.writeheader()
            writer.writerows(rows)

    def test_pending_and_no_overwrite(self):
        self.assertEqual(acceptance.check(self.path), {"pending": 580})
        with self.assertRaises(FileExistsError):
            acceptance.create(self.path)

    def test_invalid_or_missing(self):
        for edit in (lambda rows: rows[0].update(result="pass"),
                     lambda rows: rows[0].update(trace_ref="=bad"),
                     lambda rows: rows[0].update(trace_ref="subscriber123456789"),
                     lambda rows: rows[0].update(direction="unknown"),
                     lambda rows: rows.pop(),
                     lambda rows: rows.append(rows[0])):
            self.path.unlink()
            acceptance.create(self.path)
            self.update(edit)
            with self.assertRaises(ValueError):
                acceptance.check(self.path)

    def test_requires_media_and_partner(self):
        for case in ("two-way-audio", "mobile-sms", "backup-route"):
            def mark(rows):
                row = next(r for r in rows if r["scenario"] == case)
                row.update(result="pass", equipment_ref="lab-device",
                           profile_ref="p1", trace_ref="trace-a", review_ref="qa",
                           run_utc="2026-01-01T12:00:00Z")
            self.path.unlink()
            acceptance.create(self.path)
            self.update(mark)
            with self.assertRaises(ValueError):
                acceptance.check(self.path)
            self.update(lambda rows: next(r for r in rows if r["scenario"] == case).update(
                media_ref="audio-a", partner_ref="lab-peer"))
            self.assertEqual(acceptance.check(self.path)["pass"], 1)


if __name__ == "__main__":
    unittest.main()
