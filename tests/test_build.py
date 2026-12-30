#!/usr/bin/env python3
"""Run build.py on synthetic rows in a temporary copy. Standard library only.

Checks the doubt rule, that hunt-only rows never reach a block output, that an empty iocs.csv builds,
and that a second build changes nothing.
"""
import csv
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COLUMNS = (ROOT / "iocs.csv").read_text().splitlines()[0].split(",")
URL = "https://vendor.example/report"


def row(value, typ="ipv4", action="block_and_hunt", context="Published C2 server"):
    return {"indicator": value, "type": typ, "category": "c2", "action": action, "confidence": "high", "context": context,
            "campaign": "Sample", "source": "Vendor", "source_url": URL, "first_seen": "2026-12-01", "last_seen": ""}


class Build(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        shutil.copy(ROOT / "build.py", self.dir)
        shutil.copytree(ROOT / "tools", self.dir / "tools", ignore=shutil.ignore_patterns("__pycache__"))
        (self.dir / "suricata").mkdir()
        (self.dir / "suricata" / "sid_map.csv").write_text("domain,dns_sid\n")

    def build(self, *rows):
        with open(self.dir / "iocs.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, COLUMNS, lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        return subprocess.run([sys.executable, "build.py"], cwd=self.dir, capture_output=True, text=True)

    def files(self):
        return {p.relative_to(self.dir).as_posix(): p.read_bytes() for p in self.dir.rglob("*")
                if p.is_file() and "__pycache__" not in p.parts}

    def test_doubtful_block_rows_stop_the_build(self):
        for note in ("Exact role not stated", "Role Not Stated by the vendor", "Not tied to the actor", "Historical address",
                     "Recheck ownership", "Legitimate tool", "Vendor does not say who runs it"):
            with self.subTest(note):
                r = self.build(row("198.51.100.20", context=note))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("198.51.100.20", r.stderr)

    def test_same_note_is_fine_on_a_hunt_only_row(self):
        r = self.build(row("198.51.100.20", action="hunt_only", context="Exact role not stated"))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_hunt_only_rows_reach_no_block_output(self):
        r = self.build(row("198.51.100.20"), row("198.51.100.21", action="hunt_only"),
                       row("bad.example", "domain"), row("maybe.example", "domain", "hunt_only"))
        self.assertEqual(r.returncode, 0, r.stderr)
        for f in ("feeds/edl_block_ipv4.txt", "feeds/edl_block_ipv4_ranges.txt", "feeds/edl_block_domains.txt",
                  "suricata/sds_ioc.rules"):
            text = (self.dir / f).read_text()
            self.assertNotIn("198.51.100.21", text, f)
            self.assertNotIn("maybe.example", text, f)
        self.assertEqual((self.dir / "feeds/edl_block_ipv4.txt").read_text(), "198.51.100.20\n")
        ids = {}
        for uuid in json.loads((self.dir / "misp/manifest.json").read_text()):
            for a in json.loads((self.dir / f"misp/{uuid}.json").read_text())["Event"]["Attribute"]:
                ids[a["value"]] = a["to_ids"]
        self.assertEqual(ids, {"198.51.100.20": True, "198.51.100.21": False, "bad.example": True,
                               "maybe.example": False, URL: False})

    def test_empty_list_builds(self):
        r = self.build()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads((self.dir / "misp/manifest.json").read_text()), {})
        for f in (self.dir / "feeds").glob("edl_*.txt"):
            self.assertEqual(f.read_bytes(), b"", f.name)
        self.assertNotIn("alert", (self.dir / "suricata/sds_ioc.rules").read_text())

    def test_second_build_changes_nothing(self):
        rows = [row("198.51.100.20"), row("198.51.100.32/29", "ipv4_range"), row("bad.example", "domain"), row("a" * 64, "sha256")]
        self.assertEqual(self.build(*rows).returncode, 0)
        first = self.files()
        self.assertEqual(self.build(*rows).returncode, 0)
        self.assertEqual(self.files(), first)


if __name__ == "__main__":
    unittest.main()
