"""The printable incident report: one page an engineer can read, print, sign and file.

It answers the questions the onshore engineers ask after a trip (10 Dec 2026 industry review), in this order:
what did the detector say and why, what happened second by second, what did the operators do, what does the
playbook say, and can this record be trusted (the evidence log's fingerprint, evidence.py).
"""

from __future__ import annotations

from datetime import datetime
from html import escape


def _e(x) -> str:
    return escape("" if x is None else str(x))


CSS = """
:root { --ink:#1b1f24; --muted:#5b6470; --line:#d5d9de; --paper:#ffffff; --soft:#f4f6f8;
        --attack:#b3261e; --fault:#9a6700; --ok:#1a7f37; }
* { box-sizing:border-box; }
body { margin:0; background:var(--soft); color:var(--ink); font:14px/1.5 system-ui, "Segoe UI", sans-serif; }
main { max-width:860px; margin:24px auto; background:var(--paper); padding:32px 36px; border:1px solid var(--line); }
h1 { font-size:22px; margin:0 0 4px; } h2 { font-size:15px; margin:26px 0 8px; padding-bottom:4px;
     border-bottom:1px solid var(--line); text-transform:uppercase; letter-spacing:.04em; color:var(--muted); }
.sub { color:var(--muted); margin:0 0 16px; }
.badge { display:inline-block; padding:2px 10px; border-radius:4px; font-weight:700; color:#fff; background:#555;
         margin-right:8px; }
.badge.ATTACK { background:var(--attack); } .badge.FAULT, .badge.HUMAN { background:var(--fault); }
.badge.PHYSICAL { background:#6639ba; } .badge.IT { background:#0969da; }
dl { display:grid; grid-template-columns:170px 1fr; gap:4px 14px; margin:0; }
dt { color:var(--muted); } dd { margin:0; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { text-align:left; padding:4px 6px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; } td.num { font-variant-numeric:tabular-nums; white-space:nowrap; }
tr.det td { font-weight:600; }
.box { padding:10px 14px; border-radius:6px; border:1px solid var(--line); background:var(--soft); }
.box.ok { border-color:var(--ok); } .box.bad { border-color:var(--attack); background:#fdecea; }
code { font:12px/1.4 ui-monospace, Consolas, monospace; word-break:break-all; }
.sign { display:grid; grid-template-columns:1fr 1fr; gap:24px; margin-top:28px; }
.sign div { border-top:1px solid var(--ink); padding-top:4px; color:var(--muted); font-size:12px; }
.noprint { margin:0 0 18px; } button { font:inherit; padding:6px 14px; cursor:pointer; }
@media (max-width:640px) { main { margin:0; padding:20px 16px; } dl { grid-template-columns:1fr; } }
@media print { body { background:#fff; } main { border:0; margin:0; max-width:none; padding:0; }
               .noprint { display:none; } tr { break-inside:avoid; } }
"""


def condense(events: list[dict], gap: int = 2) -> list[dict]:
    """Fold an event that repeats every second (e.g. a foreign write each second of an attack) into one row, so the
    printed timeline stays readable. The CSV export and the evidence log keep every line."""
    out: list[dict] = []
    runs: dict[tuple, dict] = {}
    for e in events:
        key = (e["tag"], e["event"], e["detail"])
        run = runs.get(key)
        if run is not None and e["second"] - run["until"] <= gap:
            run["until"], run["times"] = e["second"], run["times"] + 1
            continue
        row = {**e, "until": e["second"], "times": 1}
        runs[key] = row
        out.append(row)
    for row in out:
        if row["times"] > 1:
            row["detail"] = (f'{row["detail"]} · ' if row["detail"] else "") + \
                            f'repeated to second {row["until"]} ({row["times"]} times)'
    return out


def _assessment_html(a: dict | None) -> str:
    """Section 3: what the answer rests on (explanation.py)."""
    if a is None:
        return "<p>No assessment available.</p>"
    items = lambda xs: "".join(f"<li>{_e(x)}</li>" for x in xs)      # noqa: E731
    limited = [g for g in a["coverage"]["groups"] if g["status"] == "limited" and not g["optional"]]
    cover = ("All the main inputs were being measured when this report was made."
             if not limited else
             "Not being measured when this report was made: " +
             "; ".join(f'{_e(g["name"])} ({_e(", ".join(g["missing"]))})' for g in limited) +
             ". Checks that need them were switched off, so their silence is not evidence.")
    return (f'<dl><dt>Basis</dt><dd><strong>{_e(a["basis_text"])}</strong></dd>'
            f'<dt>Other possible causes</dt><dd>{"<ul>" + items(a["alternatives"]) + "</ul>" if a["alternatives"] else "-"}</dd>'
            f'<dt>Check next</dt><dd>{"<ul>" + items(a["next_checks"]) + "</ul>" if a["next_checks"] else "-"}</dd>'
            f'<dt>Inputs</dt><dd>{cover}</dd></dl>'
            f'<p class="sub">{_e(a["confidence_note"])} {_e(a["coverage"]["note"])}</p>')


def render(inc: dict, events: list[dict], integrity: dict | None, source: str = "",
           assessment: dict | None = None) -> str:
    made = datetime.now().astimezone().isoformat(timespec="seconds")
    label = inc["label"]
    events = condense(events)

    facts = [
        ("Answer", f'<span class="badge {_e(label)}">{_e(label)}</span>{_e(inc["culprit"])}'),
        ("Confidence", _e(inc.get("confidence") or "-")
         + (f' &middot; agreeing evidence: {_e(", ".join(inc["evidence"]))}' if inc.get("evidence") else "")),
        ("Points elsewhere", _e(", ".join(inc["conflicts"])) if inc.get("conflicts") else "nothing"),
        ("Also named", _e(", ".join(inc["also_seen"])) if inc.get("also_seen") else "-"),
        ("Opened", _e(inc["opened"])),
        ("Console seconds", f'{inc["first_tick"]} to {inc["last_tick"]} ({inc["seconds_seen"]} s with this answer)'),
        ("Status", _e(inc["status"]) + (f' &middot; {_e(inc["outcome"])}' if inc.get("outcome") else "")
         + (f' &middot; owner {_e(inc["owner"])}' if inc.get("owner") else "")),
        ("MITRE ATT&amp;CK for ICS", _e(inc.get("mitre") or "-")),
        ("Data source", _e(source or "-")),
    ]
    if inc.get("drill"):
        facts.append(("Note", f'Training drill: {_e(inc["drill"])}'))
    facts_html = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in facts)

    rows = "".join(
        f'<tr class="{"det" if e["tag"] == "Detector" else ""}"><td class="num">{e["second"]}</td>'
        f'<td class="num">{_e(e["time"][11:19])}</td><td>{_e(e["tag"])}</td><td>{_e(e["event"])}</td>'
        f'<td>{_e(e["detail"])}</td></tr>' for e in events)
    timeline = (f"<table><thead><tr><th>Second</th><th>Time</th><th>Tag</th><th>Event</th><th>Detail</th></tr></thead>"
                f"<tbody>{rows}</tbody></table>") if events else "<p>No state changes were kept for this window.</p>"

    hist = "".join(
        f'<tr><td class="num">{_e(h["time"][11:19])}</td><td>{_e(h["who"])}</td><td>{_e(h["what"])}</td>'
        f'<td>{_e(h["note"])}</td></tr>' for h in inc.get("history", []))

    if integrity is None:
        trust = ('<div class="box bad"><strong>No evidence log.</strong> The console was started with --no-log, so '
                 'this report is not backed by a fingerprinted record on disk.</div>')
    else:
        ok = integrity["ok"]
        warn = (f'<p><strong>Warning:</strong> {integrity["write_errors"]} entries could not be written to disk '
                f'(full disk?).</p>') if integrity.get("write_errors") else ""
        trust = (f'<div class="box {"ok" if ok else "bad"}"><strong>{"Log intact" if ok else "LOG FAILED ITS CHECK"}'
                 f'</strong> &middot; {_e(integrity["message"])}{warn}'
                 f'<dl style="margin-top:8px"><dt>Evidence log</dt><dd><code>{_e(integrity["path"])}</code></dd>'
                 f'<dt>Entries</dt><dd>{integrity["entries"]}</dd>'
                 f'<dt>Latest fingerprint</dt><dd><code>{_e(integrity["head"])}</code></dd></dl></div>'
                 f'<p>Every line of the evidence log carries a SHA-256 fingerprint of itself and of the line before '
                 f'it, so a changed, removed or inserted line breaks the chain. Copy the latest fingerprint above to '
                 f'the shift log or a second computer. Later, anyone can check that the log still holds it:</p>'
                 f'<p><code>python "FAULT OR ATTACK.py" --verify-log "{_e(integrity["path"])}" --expect '
                 f'{_e(integrity["head"])}</code></p>')

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Incident {inc["id"]} report</title><style>{CSS}</style></head>
<body><main>
<p class="noprint"><button type="button" onclick="window.print()">Print or save as PDF</button></p>
<h1>Incident #{inc["id"]}: {_e(label)} &middot; {_e(inc["culprit"])}</h1>
<p class="sub">Fault or Attack incident report &middot; generated {_e(made)}</p>

<h2>1. What the detector concluded</h2>
<dl>{facts_html}</dl>

<h2>2. Why</h2>
<p>{_e(inc["reason"])}</p>

<h2>3. What this answer rests on</h2>
{_assessment_html(assessment)}

<h2>4. Sequence of events</h2>
<p class="sub">Every state change from 120 s before the incident opened to 30 s after it was last seen. Detector answers
are in bold.</p>
{timeline}

<h2>5. What the operators did</h2>
{f'<table><thead><tr><th>Time</th><th>Who</th><th>What</th><th>Note</th></tr></thead><tbody>{hist}</tbody></table>'
 if hist else "<p>No actions recorded.</p>"}

<h2>6. Recommended response</h2>
<dl><dt>What to do</dt><dd>{_e(inc["action"])}</dd>
<dt>Playbook</dt><dd>{_e(inc["playbook"])} (docs/Brunei OT Incident Playbook.md)</dd></dl>
<p>The detector is decision support. A person verifies the plant before anything is escalated to BruCERT, and the
emergency shutdown and blowdown systems act on their own, whatever this report says.</p>

<h2>7. Can this record be trusted?</h2>
{trust}

<div class="sign"><div>Reviewed by (name, role)</div><div>Signature and date</div></div>
</main></body></html>
"""
