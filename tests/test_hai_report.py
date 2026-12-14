"""Score alarm starts separately from actual time above a threshold."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fault_or_attack.hai_validation import HAI_TAGS, HaiDataError, _check_clock, hai_burden, hai_load
from fault_or_attack.hai_report import FILES, OUTPUT, render, verify_files


class ScoringTests(unittest.TestCase):
    def test_merged_gaps_and_overlaps_are_not_alarm_seconds(self):
        alarms={"a":[False,True,False,True,False], "b":[False,True,False,False,False]}
        score=hai_burden(alarms,[False]*5)
        self.assertEqual(score["active_seconds"],2)
        self.assertEqual(score["normal_seconds"],5)
        self.assertEqual(score["active_fraction"],.4)
        event,=score["false_episodes"]
        self.assertEqual((event["span_seconds"],event["active_seconds"]),(3,2))
        self.assertEqual(event["checks"],{"a":2,"b":1})

    def test_alarm_tail_counts_without_a_fresh_false_start(self):
        score=hai_burden({"rule":[True]*6},[True,True,True,True,False,False])
        self.assertEqual(score["active_seconds"],2)
        self.assertEqual(score["false_episodes"],[])
        self.assertEqual(score["active_fraction"],1.)
        self.assertIsNone(hai_burden({"rule":[False]},[True])["active_fraction"])
        with self.assertRaises(HaiDataError):
            hai_burden({"rule":[True,False]},[True])

    def test_gap_exactly_at_merge_limit(self):
        flags=[i in (0,60,121) for i in range(122)]
        events=hai_burden({"rule":flags},[False]*122)["false_episodes"]
        self.assertEqual([(e["start"],e["end"]) for e in events],[(0,60),(121,121)])

    def test_gaps_na_values_and_invalid_labels_stop_scoring(self):
        with self.assertRaisesRegex(HaiDataError,"one sample per second"):
            _check_clock(["2026-01-01 00:00:00","2026-01-01 00:00:02"],"test")
        with TemporaryDirectory() as folder:
            path=Path(folder)/"train1.csv"
            header="timestamp,"+",".join(HAI_TAGS)
            values="2026-01-01 00:00:01,"+",".join("1" for _ in HAI_TAGS)
            path.write_text(header+"\n"+values+"\n")
            with self.assertRaisesRegex(HaiDataError,"label"):
                hai_load(str(path),require_label=True)
            for bad in ["0.9","nan","2"]:
                path.write_text(header+",Attack\n"+values+","+bad+"\n")
                with self.assertRaises(HaiDataError):
                    hai_load(str(path))
            path.write_text(header+",Attack\n"+values[:-1]+"inf,0\n")
            with self.assertRaises(HaiDataError):
                hai_load(str(path))
            with self.assertRaisesRegex(HaiDataError,"differs"):
                verify_files(Path(folder))

    def test_offline_evidence_contains_the_miss_and_both_policies(self):
        content=OUTPUT.read_text(encoding="utf8")
        raw=content.split('id="dataset">',1)[1].split('</script>',1)[0]
        data=json.loads(raw)
        self.assertEqual(data["files"],FILES)
        self.assertEqual(content,render(data))
        for p in data["policies"]:
            self.assertEqual((p["tank_hits"],p["tank"],p["hits"],p["events"]),(7,8,7,24))
            self.assertEqual(p["normal"],151034)
            self.assertEqual([a["id"] for a in p["cases"] if a["scope"]=="tank" and a["first"] is None],["A202"])
            self.assertEqual((p["false"],p["active"]),(5,900) if p["trial"] else (4,11486))
            for case in p["cases"]:
                window=data["windows"][case["key"]]
                first,last=case["start"]-window["offset"],case["end"]-window["offset"]
                count=last+1+(data["grace"] if case["scope"]!="false" else 0)
                self.assertTrue(all(len(v)>=count for v in window["signals"].values()))
                flags={t for k,spans in window["flags"].items() if not (p["trial"] and k==data["setpoint"])
                       for a,b in spans for t in range(a,b+1) if first<=t<count}
                self.assertEqual(len(flags),case["active"])
                self.assertEqual(min(flags)+window["offset"] if flags else None,case["first"])
