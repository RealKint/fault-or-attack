"""Offline site manifests use one independent recorded-data engine per tag."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from fault_or_attack.admin.site import load_site
from fault_or_attack.admin.sources import CsvSource
from fault_or_attack.config import Config


SETTINGS = dict(pump_flow=4, demand=2, sensor_noise=0.3, normal_packets=10, low_alarm=15, high_alarm=85)


class SiteTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.manifest = self.root / "site.json"
        self.logs = self.root / "audit"
        self.csv = self.root / "first.csv"
        self.csv.write_bytes(b"\xef\xbb\xbftime,LT,unknown_writes,alarm_code\r\n100,80,1,L1\r\n101,78,1,\r\n")
        (self.root / "data").mkdir()
        self.other = self.root / "data" / "second.csv"
        self.other.write_text("tick,sensor,unknown_writes,alarm_code,equipment_tag\n"
                              "100,80,1,L1,P-101\n101,78,1,,P-101\n", encoding="utf-8")
        self.first = dict(tag="P-202", name="Transfer", recording="first.csv",
                          columns={"sensor": "LT", "tick": "time"}, settings=dict(SETTINGS))
        self.second = dict(tag="P-101", name="Return", recording="data/second.csv",
                           settings=dict(SETTINGS, pump_flow=6, normal_packets=25, high_alarm=75))
        self.data = {"site": "Demo works", "equipment": [self.first, self.second]}

    def load(self, data, logs=None):
        self.manifest.write_text(json.dumps(data), encoding="utf-8")
        return load_site(str(self.manifest), logs)

    def test_replays_to_end_with_distinct_profiles_and_same_source_ticks(self):
        site = self.load(self.data)
        self.assertEqual(site.name, "Demo works")
        self.assertEqual(list(site.engines), ["P-202", "P-101"])
        first, second = site.engines.values()
        self.assertEqual(first.cfg.pump_flow, 4)
        self.assertEqual(second.cfg.pump_flow, 6)
        self.assertIsNone(first.last.screen_alarm)
        self.assertEqual(second.last.screen_alarm, "High-level alarm")
        for tag, engine in site.engines.items():
            self.assertEqual(engine.cfg.control, "onoff")
            self.assertTrue(engine.finished and engine.source.finished)
            self.assertEqual(engine.state()["observation_state"], "ended")
            self.assertEqual((engine.clock, engine.last.tick), (2, 101))
            self.assertIsNone(engine.log.log_path)
            self.assertIsNone(engine.thread)
            self.assertEqual(engine.profile, site.profiles[tag])
            self.assertEqual(engine.last.equipment_tag, tag)
            review = engine.review(engine.log.get(1).review_id)
            self.assertEqual(review["coverage"]["state"], "partial")
            self.assertEqual([s["plant_t"] for s in review["samples"]], [100, 101])
            self.assertEqual({s["metadata"]["equipment_tag"] for s in review["samples"]}, {tag})
        self.assertEqual(site.profiles["P-202"], dict(
            site="Demo works", tag="P-202", name="Transfer", settings=SETTINGS,
            columns=self.first["columns"], recording_sha256=hashlib.sha256(self.csv.read_bytes()).hexdigest()))
        self.assertEqual(site.profiles["P-101"]["columns"], {})
        self.assertNotIn(self.root.name, json.dumps(site.profiles, allow_nan=False))
        self.assertNotIn(self.root.name, first.source.describe()["name"])

    def test_incidents_reviews_and_operator_actions_are_isolated(self):
        site = self.load(self.data, self.logs)
        first, second = site.engines.values()
        self.assertIsNot(first.detector, second.detector)
        self.assertNotEqual(first.archive.session, second.archive.session)
        with self.assertRaises(KeyError):
            second.review(first.log.get(1).review_id)
        first.log.acknowledge(1, "Reviewer", "Check the log")
        self.assertEqual(second.log.get(1).status, "new")
        self.assertEqual(first.log.log_path.parent, self.logs / "P-202")
        self.assertEqual(second.log.log_path.parent, self.logs / "P-101")
        self.assertIn("Reviewer", first.log.log_path.read_text(encoding="utf-8"))
        self.assertNotIn("Reviewer", second.log.log_path.read_text(encoding="utf-8"))

    def test_bad_manifest_structure_and_unknown_keys(self):
        for data in ([], {}, dict(self.data, site=" "), dict(self.data, equipment=[]),
                     dict(self.data, equipment={}), dict(self.data, ignored=1),
                     dict(self.data, equipment=[None]), dict(self.data, equipment=[{"tag": "P"}]),
                     dict(self.data, equipment=[dict(self.first, name="")]),
                     dict(self.data, equipment=[dict(self.first, control="pid")])):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.load(data)
        self.manifest.write_text('{"site":"A","site":"B","equipment":[]}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            load_site(self.manifest)

    def test_same_tag_at_two_sites_never_shares_an_audit_file(self):
        a = self.load(self.data, self.logs).engines["P-202"]
        b = self.load(dict(self.data, site="Second site"), self.logs).engines["P-202"]
        self.assertNotEqual(a.log.log_path, b.log.log_path)
        a.log.acknowledge(1, "Alice", "First site only")
        for engine in (a, b):
            raw = engine.log.log_path.read_text(encoding="utf-8")
            self.assertEqual("First site only" in raw, engine is a)
            for line in raw.splitlines():
                event = json.loads(line)
                self.assertEqual(event["site"], engine.profile["site"])
                self.assertEqual(event["equipment_tag"], "P-202")
                self.assertEqual(event["recording_sha256"], engine.profile["recording_sha256"])
                self.assertEqual(event["session"], engine.archive.session)

    def test_all_six_settings_required_and_valid(self):
        broken = [{k: v for k, v in SETTINGS.items() if k != missing} for missing in SETTINGS]
        for key, values in {
            "pump_flow": [0, -1, float("inf"), True, "4"], "demand": [-1, float("nan")],
            "sensor_noise": [-1, None], "normal_packets": [0, -1, 2.5, False],
            "low_alarm": [-1, 85], "high_alarm": [15, 101], "control": ["pid"],
        }.items():
            broken.extend(dict(SETTINGS, **{key: v}) for v in values)
        for settings in [None, [], *broken]:
            with self.subTest(settings=settings), self.assertRaisesRegex(ValueError, "P-202"):
                self.first["settings"] = settings
                self.load(self.data)

    def test_unsafe_or_duplicate_tags_and_duplicate_recordings(self):
        for tag in ("", "P 2", "../A", "aux", "COM1", "A\\file", "A:1", "P-202", "p-202", 123):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "tag"):
                self.second["tag"] = tag
                self.load(self.data)
        self.second.update(tag="P-101", recording="first.csv", columns=self.first["columns"])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.load(self.data)

    def test_unsafe_or_missing_recording_has_no_partial_audit_log(self):
        for path in ("", None, "absent.csv", str(self.other), "../first.csv", r"..\first.csv",
                     r"C:\temp\file.csv", r"C:file.csv", "//host/share/log.csv", "/file.csv",
                     "first.csv:stream", "data", "data/../first.csv"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "P-101"):
                self.second["recording"] = path
                self.load(self.data, self.logs)
            self.assertFalse(self.logs.exists())

    def test_bad_mappings_including_missing_explicit_alias(self):
        for columns in ([], None, {"bad_signal": "sensor"}, {"sensor": ""}, {"sensor": 1},
                        {"sensor": "missing"}, {"tick": "missing"}, {"pump_cmd": "absent"},
                        {"pump_cmd": "unknown_writes", "unknown_writes": "unknown_writes"}):
            with self.subTest(columns=columns), self.assertRaisesRegex(ValueError, "P-101"):
                self.second["columns"] = columns
                self.load(self.data)

    def test_site_rejects_extra_or_missing_cells_even_for_unused_columns(self):
        for row, size in [("1,50", 2), ("1,50,ok,", 4)]:
            with self.subTest(row=row):
                self.other.write_text("tick,sensor,unused\n0,51,ok\n" + row + "\n", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, f"P-101.*line 3.*expected 3.*got {size}"):
                    self.load(self.data, self.logs)
                self.assertFalse(self.logs.exists())

    def test_site_rejects_malformed_quotes_in_headers_or_rows(self):
        for text, line in [('tick,sensor,"remark\n0,51,hi\n', 1),
                           ('tick,sensor,remark\n0,51,"unfinished\n', 2),
                           ('tick,sensor,remark\n0,51,"read"more\n', 2),
                           ('tick,sensor,remark\n0,51,rea"d\n', 2),
                           ('tick,sensor,remark\n0,51,"first\nrow"\n1,50,"end\n', 4)]:
            with self.subTest(text=text):
                self.other.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, f"P-101.*line {line}.*CSV"):
                    self.load(self.data)

    def test_site_accepts_explicit_blanks_and_escaped_or_multiline_fields(self):
        self.other.write_text('tick,sensor,source_alarm,pump_feedback\n'
                              '0,51,"Transfer, ""A""",\n1,50,"Two\nlines",""\n',
                              encoding="utf-8", newline="")
        second = self.load(self.data).engines["P-101"]
        self.assertEqual([r["pump_feedback"] for r in second.trend], [None, None])
        self.assertEqual([r["metadata"]["source_alarm"] for r in second.trend],
                         ['Transfer, "A"', "Two\nlines"])

    def test_invalid_recorded_tags_or_ticks(self):
        for body in ("tick,sensor,equipment_tag\n0,70,P-999\n",
                     "tick,sensor,equipment_tag\n0,70,P-101\n1,69,P-102\n",
                     "tick,sensor\n1,70\n3,69\n", "tick,sensor\n,70\n", "sensor\n70\n"):
            with self.subTest(csv=body), self.assertRaisesRegex(ValueError, "P-101"):
                self.other.write_text(body, encoding="utf-8")
                self.load(self.data)
        # A single recording outside site mode may still use its row number as tick.
        self.assertEqual(CsvSource(str(self.other), Config()).next().tick, 0)
