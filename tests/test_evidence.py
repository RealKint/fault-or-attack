"""The tamper-evident evidence log (evidence.py) and the printable incident report (admin/report.py).

Why: the Dragos 2025 OT Year in Review found that after an incident the data is usually gone, and oil and gas
tabletop exercises struggle most with DOCUMENT; our 10 Dec 2026 industry review said engineers verify
sequence-of-event data before escalating. These tests try each way of tampering with the log and check it is caught.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fault_or_attack import cli                                      # noqa: E402
from fault_or_attack.admin.engine import Engine                      # noqa: E402
from fault_or_attack.admin.incidents import IncidentLog              # noqa: E402
from fault_or_attack.admin.sources import SimulatedSource            # noqa: E402
from fault_or_attack.config import Config                            # noqa: E402
from fault_or_attack.evidence import EvidenceLog, fingerprint, verify  # noqa: E402


def small_log(folder: Path, entries: int = 6) -> Path:
    log = EvidenceLog(folder / "evidence-test.jsonl", source="test")
    for i in range(entries - 1):
        log.append("event", second=i, tag="P-101 command", event="RUN" if i % 2 else "STOP", detail="")
    return log.path


def lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def write(path: Path, rows: list[str]) -> None:
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


class HashChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_untouched_log_is_intact(self):
        path = small_log(self.dir)
        r = verify(path)
        self.assertTrue(r["ok"], r["message"])
        self.assertEqual(r["entries"], 6)
        self.assertEqual(r["head"], json.loads(lines(path)[-1])["hash"])
        self.assertTrue(r["message"].startswith("INTACT"))

    def test_changing_one_value_is_caught_on_that_line(self):
        path = small_log(self.dir)
        rows = lines(path)
        entry = json.loads(rows[3])
        entry["event"] = "STOP" if entry["event"] == "RUN" else "RUN"      # someone hides a pump start
        rows[3] = json.dumps(entry)
        write(path, rows)
        r = verify(path)
        self.assertFalse(r["ok"])
        self.assertEqual(r["bad_line"], 4)
        self.assertIn("changed", r["problem"])
        self.assertIn("3 entries before it check out", r["message"])

    def test_changing_a_value_and_its_own_fingerprint_is_still_caught(self):
        # A cleverer edit: fix up the edited line's own hash. The NEXT line still points at the old hash.
        path = small_log(self.dir)
        rows = lines(path)
        entry = json.loads(rows[2])
        entry["detail"] = "nothing happened"
        entry["hash"] = fingerprint(entry)
        rows[2] = json.dumps(entry)
        write(path, rows)
        r = verify(path)
        self.assertFalse(r["ok"])
        self.assertEqual(r["bad_line"], 4)

    def test_deleting_a_line_is_caught(self):
        path = small_log(self.dir)
        rows = lines(path)
        del rows[2]
        write(path, rows)
        r = verify(path)
        self.assertFalse(r["ok"])
        self.assertEqual(r["bad_line"], 3)
        self.assertIn("removed", r["problem"])

    def test_cutting_off_the_end_needs_the_copied_fingerprint(self):
        path = small_log(self.dir)
        head = verify(path)["head"]
        write(path, lines(path)[:-2])
        self.assertTrue(verify(path)["ok"], "a shorter chain is still a valid chain on its own")
        r = verify(path, expect=head)
        self.assertFalse(r["ok"])
        self.assertIn("not in this log", r["problem"])

    def test_rewriting_the_whole_file_needs_the_copied_fingerprint(self):
        path = small_log(self.dir)
        head = verify(path)["head"]
        path.unlink()
        forged = small_log(self.dir, entries=6)          # same shape, fresh fingerprints (different times/contents)
        rows = lines(forged)
        entry = json.loads(rows[1])
        entry["detail"] = "forged"
        prev = entry["prev"]
        rebuilt = [rows[0]]
        for raw in rows[1:]:                               # recompute every fingerprint after the edit
            e = json.loads(raw)
            if e["n"] == 2:
                e = entry
            e["prev"] = prev
            e["hash"] = fingerprint(e)
            prev = e["hash"]
            rebuilt.append(json.dumps(e))
        write(forged, rebuilt)
        self.assertTrue(verify(forged)["ok"], "a fully recomputed chain passes on its own: the known limit")
        self.assertFalse(verify(forged, expect=head)["ok"], "but not against a fingerprint copied beforehand")

    def test_expected_fingerprint_with_later_entries_is_fine(self):
        log = EvidenceLog(self.dir / "evidence-grow.jsonl")
        early = log.append("event", second=1, tag="t", event="e", detail="")
        log.append("event", second=2, tag="t", event="e", detail="")
        r = verify(log.path, expect=early)
        self.assertTrue(r["ok"], r["message"])
        self.assertIn("written after it", r["message"])
        self.assertTrue(verify(log.path, expect=log.head.upper())["ok"], "fingerprints are not case-sensitive")

    def test_half_written_last_line_and_empty_file(self):
        path = small_log(self.dir)
        path.write_text(path.read_text(encoding="utf-8") + '{"n": 7, "time"', encoding="utf-8")
        r = verify(path)
        self.assertFalse(r["ok"])
        self.assertIn("not complete", r["problem"])
        empty = self.dir / "evidence-empty.jsonl"
        empty.write_text("", encoding="utf-8")
        self.assertFalse(verify(empty)["ok"])
        self.assertFalse(verify(self.dir / "missing.jsonl")["ok"])


class ConsoleEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_console(self, key: str | None, seconds: int, log_dir: Path | None) -> Engine:
        cfg = Config()
        eng = Engine(SimulatedSource(cfg), cfg, IncidentLog(log_dir))
        if key:
            eng.source.start_drill(key, lead=150)
        for _ in range(seconds):
            eng.step()
        return eng

    def test_an_attack_leaves_a_complete_intact_record(self):
        eng = self.run_console("command", 500, self.dir)
        attack = [i for i in eng.log.as_list() if i["label"] == "ATTACK"]
        self.assertTrue(attack, [i["label"] for i in eng.log.as_list()])
        eng.log.acknowledge(attack[0]["id"], "Operator A", "called the field technician")

        r = verify(eng.evidence.path)
        self.assertTrue(r["ok"], r["message"])
        entries = [json.loads(x) for x in lines(eng.evidence.path)]
        kinds = {e["kind"] for e in entries}
        self.assertTrue({"start", "reading", "event", "verdict", "incident"} <= kinds, kinds)
        self.assertTrue(any(e["kind"] == "verdict" and e["label"] == "ATTACK" for e in entries))
        self.assertTrue(any(e["kind"] == "incident" and e["event"] == "acknowledged" and e["who"] == "Operator A"
                            for e in entries))
        readings = [e for e in entries if e["kind"] == "reading"]
        self.assertNotIn("level", readings[0], "only what the detector could see; never the hidden plant truth")
        quiet = [e["second"] for e in readings if e["second"] < 100]
        self.assertTrue(all(s % 10 == 0 for s in quiet), "while all is quiet, one reading every 10 s")

    def test_incident_report(self):
        eng = self.run_console("command", 500, self.dir)
        inc = [i for i in eng.log.as_list() if i["label"] == "ATTACK"][0]
        eng.log.add_note(inc["id"], "Operator A", "<script>alert(1)</script>")
        page = eng.report_html(inc["id"])
        self.assertIn(f"Incident #{inc['id']}: ATTACK", page)
        self.assertIn("Log intact", page)
        self.assertIn(eng.evidence.head, page, "the report shows the latest fingerprint")
        self.assertIn("&lt;script&gt;", page, "operator notes are escaped")
        self.assertNotIn("<script>alert", page)
        self.assertIn("P-101 command", page, "the sequence of events is in the report")
        last = json.loads(lines(eng.evidence.path)[-1])
        self.assertEqual((last["kind"], last["incident"]), ("report", inc["id"]), "making a report is logged")
        with self.assertRaises(ValueError):
            eng.report_html(999)

    def test_report_after_tampering_says_so(self):
        eng = self.run_console("command", 500, self.dir)
        inc = [i for i in eng.log.as_list() if i["label"] == "ATTACK"][0]
        rows = lines(eng.evidence.path)
        rows[5] = rows[5].replace('"second": ', '"second": 1')
        write(eng.evidence.path, rows)
        page = eng.report_html(inc["id"])
        self.assertIn("LOG FAILED ITS CHECK", page)

    def test_without_a_log_folder_nothing_is_written_and_the_report_says_so(self):
        eng = self.run_console("command", 500, None)
        self.assertIsNone(eng.evidence)
        inc = [i for i in eng.log.as_list() if i["label"] == "ATTACK"][0]
        self.assertIn("No evidence log", eng.report_html(inc["id"]))


class VerifyCommandTests(unittest.TestCase):
    def test_command_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = small_log(Path(tmp))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cli.main(["--verify-log", str(path)])
            self.assertIn("INTACT", out.getvalue())
            rows = lines(path)
            rows[1] = rows[1].replace("STOP", "RUN")
            write(path, rows)
            with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
                cli.main(["--verify-log", str(path)])
            self.assertEqual(stop.exception.code, 1)
            self.assertIn("TAMPERED: line 2", out.getvalue())


if __name__ == "__main__":
    unittest.main()
