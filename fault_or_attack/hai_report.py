"""Build an offline, inspectable replay of both bundled HAI 22.04 test files."""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path

from .config import PROJECT_DIR
from .hai_validation import HAI_MERGE, HAI_RECOVERY, HaiDataError, HaiRun, hai_burden, hai_events, hai_run

FILES = {
    "train1": "63383690ffc5344ba68a019c7000854a4d341a22d743ac035f5207072a197b33",
    "test1": "19627f5dac40c3a5039e7468cfd6c6e4ccd37a85055671e8c349b6bce5f50ed1",
    "test2": "b2ba5d6665deee1c86870a3970417b51a3e640a2cc18b9f8de2d6d8a21979923",
}
SIGNALS = ("P1_LIT01", "P1_B3004", "P1_FT03Z", "P1_B3005",
           "P1_LCV01D", "P1_LCV01Z", "P1_FCV03D", "P1_FCV03Z")
SETPOINT = "never-seen setpoint"
GRACE = 60
SOURCE = Path(__file__).with_name("testbed")
OUTPUT = PROJECT_DIR / "reports" / "hai-review.html"


def verify_files(folder: Path) -> None:
    """The event identifiers and scope map apply only to these labelled files."""
    for stem, expected in FILES.items():
        path = folder / (stem + ".csv")
        with path.open("rb") as stream:
            digest = sha256()
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        if digest.hexdigest() != expected:
            raise HaiDataError(f"{path.name} differs from the HAI 22.04 input. Check data/hai/README.md.")


def _window(run: HaiRun, first: int, last: int):
    a, b = max(0, first - 60), min(len(run.stamps), last + GRACE + 1)
    # Keep every raw second. No averages or interpolated samples are plotted.
    return {"offset": a, "time": run.stamps[a], "signals": {s: run.readings[s][a:b] for s in SIGNALS},
            "flags": {name: hai_events(values[a:b]) for name,values in run.alarms.items()},
            "excluded": hai_events(run.busy[a:b])}


def _policy(run: HaiRun, windows: dict, *, context_only: bool):
    """Apply the same event definition to both policies, including alarm merges and recovery."""
    checks = {k:v for k,v in run.alarms.items() if not (context_only and k == SETPOINT)}
    flags = [any(row) for row in zip(*checks.values())]
    burden = hai_burden(checks, run.busy)
    stem = run.report["file"]
    cases = []
    starts = [a for a, _ in hai_events(flags, HAI_MERGE)]

    def add(case):
        start, end = case["start"], case["end"]
        key = f"{stem}-{start}-{end}"
        if key not in windows:
            windows[key] = _window(run, start, end)
        cases.append({**case, "key":key, "file":stem, "from":run.stamps[start], "to":run.stamps[end]})

    for row in run.report["attacks"]:
        s, e = row["start"], row["end"]
        stop = min(e + GRACE + 1, len(flags))
        first = next((i for i in range(s, stop) if flags[i]), None)
        fired = [name for name,values in checks.items() if any(values[s:stop])]
        delay = None if first is None else first-s
        if not context_only and (row["checks"] != fired or row["delay"] != delay):
            raise HaiDataError(f"Original scoring mismatch in {row['id']}")
        add({"id":row["id"], "target":row["target"], "scope":"tank" if row["in_scope"] else "other",
             "start":s, "end":e, "first":first, "checks":fired,
             "new_alarm":next((t for t in starts if s <= t < stop),None),
             "active":sum(flags[s:stop]), "active_during":sum(flags[s:e+1])})
    for i, row in enumerate(burden["false_episodes"], start=1):
        add({"id":f"F{stem[-1]}.{i}", "target":"Alarm outside labelled events and recovery", "scope":"false",
             "start":row["start"], "end":row["end"], "first":row["start"], "checks":list(row["checks"]),
             "active":row["active_seconds"], "normal_active":row["normal_active_seconds"]})
    return {"cases":cases, "normal":burden["normal_seconds"], "active":burden["active_seconds"],
            "by_check":burden["outside_by_check"]}


def make_data(runs: list[HaiRun]) -> dict:
    if [r.report["file"] for r in runs] != ["test1", "test2"]:
        raise HaiDataError("The testbed report requires both test files in order")
    windows = {}
    policies = []
    for trial in [False, True]:
        scores = [_policy(run, windows, context_only=trial) for run in runs]
        cases = [case for score in scores for case in score["cases"]]
        attacks = [c for c in cases if c["scope"] != "false"]
        tank = [c for c in attacks if c["scope"] == "tank"]
        policy = {"trial":trial, "cases":cases, "normal":sum(s["normal"] for s in scores),
                  "active":sum(s["active"] for s in scores),
                  "false":len(cases)-len(attacks), "hits":sum(c["first"] is not None for c in attacks),
                  "events":len(attacks), "tank":len(tank), "tank_hits":sum(c["first"] is not None for c in tank),
                  "during":sum(c["active_during"]>0 for c in tank),
                  "new":sum(c["new_alarm"] is not None for c in tank),
                  "by_check":{k:sum(s["by_check"].get(k,0) for s in scores) for k in runs[0].alarms}}
        policies.append(policy)
    return {"schema":1, "files":FILES, "policies":policies, "windows":windows,
            "tests":[{"file":r.report["file"],"from":r.stamps[0],"to":r.stamps[-1],"seconds":len(r.stamps)}
                     for r in runs],
            "setpoint":SETPOINT,"merge":HAI_MERGE,"recovery":HAI_RECOVERY,"grace":GRACE}


def render(data: dict) -> str:
    encoded = json.dumps(data, ensure_ascii=True, separators=(",",":"), allow_nan=False).replace("<",r"\u003c")
    template = (SOURCE / "report.html").read_text(encoding="utf-8")
    return (template.replace("/* report.css */", (SOURCE/"report.css").read_text(encoding="utf-8"))
            .replace("/* report.js */", (SOURCE/"report.js").read_text(encoding="utf-8"))
            .replace("<!-- data -->", encoded))


def main():
    folder = PROJECT_DIR / "data" / "hai"
    verify_files(folder)
    runs = [hai_run(str(folder/"train1.csv"), str(folder/(stem+".csv"))) for stem in ("test1", "test2")]
    data = make_data(runs)
    content = render(data)
    OUTPUT.parent.mkdir(parents=True,exist_ok=True)
    tmp = OUTPUT.with_suffix(".html.tmp")
    tmp.write_text(content,encoding="utf-8",newline="\n")
    tmp.replace(OUTPUT)
    print(f"Wrote {OUTPUT}")


if __name__ == "__main__":
    main()
