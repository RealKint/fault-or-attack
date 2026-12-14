# Fault or Attack software prototype

## Offline review · 15 December 2026

On Windows, double-click **Open offline review.cmd** in the repository with Python 3.10 or newer installed. The launcher opens the local console in your browser and keeps the review in memory. The packaged edition includes Python. Extract the whole ZIP and run **Start review.exe**. Both editions start with simulated equipment and have no connection to a plant.

Choose **Open CSV → Try a sample → Check recording → Open review**. P-204 reports an alarm at second 21. Select seconds 17 and 18. The command is off while the motor feedback still says running. That feedback arrived two seconds late. The signals agree again at the alarm, and there is no independent flow reading to confirm what the motor did.

For a single pump, open a UTF-8 CSV with one row per second and a continuous tick or timestamp. The limit is 14,400 rows and 4 MiB. Choose **Evidence only** if the equipment settings are unknown. For several pumps, [the sample site](../data/demo-site/site.json) shows how each tag gets its own file, units and settings. Verify the settings before using the on/off detector.

Use **Find time** to inspect a specific reading and **Field notes** to record a check. **Handoff** creates a readable copy. Before closing, use **Save for later → Save progress** for each pump. Keep the original CSV with the downloaded JSON. To resume, open the same CSV and select **Use profile or resume**. Only submitted notes are saved. Progress files contain names and decisions in plain text and have no signature.

### What the tests show

The simulated valve check now distinguishes an unexpectedly large fall from a missing fall. A weak valve correlation must also persist after excluding frozen readings and the first catch-up step. Each comparison below uses 12 scenarios, three durations and two backup sensor settings. A correct call means the first firm diagnosis at or after onset matched the fault or attack category. An unresolved case counts as a miss.

| Simulation seeds | Correct before | Correct after | Faults called attacks, before → after | Attacks called faults, before → after |
|---|---:|---:|---:|---:|
| 1–20 | 1,348 / 1,440 | 1,355 / 1,440 | 13 → 0 | 2 → 2 |
| 101–120 | 1,347 / 1,440 | 1,352 / 1,440 | 7 → 0 | 2 → 2 |

One simulated attack in the first set changed from a correct call to unresolved. These runs measure the simulator only.

The [offline HAI report](../reports/hai-review.html) uses separate valve checks. Across two test days, alarms began during 7 of 8 labelled tank attacks and 7 of 24 attacks overall. Four false alarm episodes accounted for a much larger time burden than the count suggests. The checks were active for 11,486 of 151,034 seconds outside labelled attacks and recovery windows. The alternative policy was explored after seeing the data. HAI lacks labelled equipment faults. Site accuracy and any time saved by operators still need independent trials.

## Investigating an alarm · 12 December 2026

The main console opens on the plant monitor. The header tracks the latest sample even as you investigate an earlier incident. A paused or finished feed shows the last reading as historical. A disconnected browser can still inspect its loaded copy. Closing an incident leaves a continuing detector finding visible.

Open **Training lab** and choose **Outside write**. After the lead-in, select **Review evidence**. The left queue includes detector cases and alarms from a recording. Each row opens a fixed snapshot. The chart, time slider, event list and sample table all select the same second. On a fresh run the first new device and outside write share second 16. Neither the order nor the sender follows from that tie. Compare the command and motor feedback at second 18. Use **Refresh** if the window is still collecting.

Open **All signals and timing** for the raw readings and supporting checks. A dash indicates an unavailable value. The work-order flag cannot identify an authorised job. The bypass flag refers specifically to the overfill trip. An operator note records its author, entry time and the selected observation when typing began. A source alarm alone has no incident to acknowledge or close.

**Case JSON** includes the snapshot, the assessment and any saved case history. **Readings CSV** contains the samples from that same revision. The operator menu keeps the shift CSV and version 1 monitor report separate. The server retains the latest 200 review windows in memory, with up to 120 seconds before and 60 seconds after an event. A restart clears them. Export any case you need to keep.

A CSV covers one asset at one-second intervals. Optional metadata includes `equipment_tag`, `alarm_code`, `source_alarm` and `alarm_state` (active or clear). A repeated alarm stays in one episode until a recorded clear. A blank state cannot establish clearance. Feedback age requires `feedback_measured_ms`, `feedback_received_ms` and an explicitly true `feedback_clock_shared`. A source tick alone gives no age.

For recorded on/off pump commands, the detector compares a mismatch against the previous three commands. It holds the cause open if the timing is ambiguous. When timing is unclear, a sustained start request with stopped feedback requires four supported samples and falling tank level before the pilot raises the pump fault. A separate write remains visible even without motor feedback. The delay range is a test assumption. No timestamp correction is applied.

In 20 healthy recordings at each of one and two seconds of motor delay, no run raised a fault or attack. All 20 delayed simulated pump faults surfaced at console seconds 34–46 after onset at 31. The four-sample check costs two seconds compared with the previous clean replay. The outside write surfaced at second 31 in all 20 runs under each of three feedback conditions (intact, delayed or missing). An unresolved result counts separately from a correct diagnosis. These checks cover controlled recordings only. No operator speed comparison or site validation has taken place.

## Earlier prototype work · 2 December 2026

The useful next step is to make the detector's evidence inspectable and test the proposed rig without buying parts. This change adds input-availability checks, an evidence report and a two-tank planning model. It uses Python's standard library and runs offline.

## Missing inputs stay unknown

A CSV can still contain only sensor A. Missing pump feedback, network events or power readings are now marked unavailable. Rules that need those inputs do not run. If essential inputs are missing and there is no stronger finding, the detector says UNKNOWN: Monitoring incomplete.

This matters because a missing network log cannot establish that the network was quiet. A missing motor-feedback column cannot establish that the motor followed its command. Blank cells also disable the affected checks. The API returns `null` for unavailable inputs.

CSV readings must use the project's units: tank levels and valve positions in percent, flow in percent of main-tank capacity per second, network counts as non-negative integers. Explicit ticks must increase by exactly one second. Without a tick column, each row represents one second. Files with another sample interval need resampling before playback. Invalid values report their line and column.

## Explain the limits of each answer

The console API now includes an `assessment` with input coverage, the basis for the answer, alternative explanations and suggested follow-up checks. High/Medium/Low remains a rule-agreement rating. It is not a probability of being right.

A fault that follows a new network device remains escalated as ATTACK under the existing incident policy. The reason now calls it a suspected attack and says that a legitimate device and an unrelated failure remain possible. A recorded foreign write is stronger evidence, but the sender's authorisation still needs checking. An IT-only result no longer claims that the plant is proven unaffected or automatically authorises continued operation.

The office-IT evaluation includes a pump failure during an IT incident. Its expected ATTACK label tests the precautionary escalation policy, not whether the program proved the pump was hacked. The README now distinguishes that response score from cause-identification accuracy.

While the console is running, open `/api/report.json` on the same local server to download a case report. This is a read-only snapshot: it contains incidents, measured inputs and the assessment, and does not acknowledge, resolve or control anything. Simulator truth is in a separate `simulation_truth` section. Recorded-data reports do not invent ground truth.

## A two-tank planning model

`fault_or_attack/rig.py` models a main tank, a reservoir, a return pump, a connecting seal and a spill tray. It accounts for liquid in litres. Transfer through the open seal depends on the difference in liquid level; the pump moves liquid from the reservoir back to the main tank. A leak moves liquid into the tray. Transfers cannot remove liquid that is not present, and overflow is accounted for in the tray.

The tank capacities and flow coefficients are planning assumptions. They have not been calibrated against purchased parts. The model assumes equal tank capacities, constant cross-sections and idealised network-event inputs. Sensor B and the seal-position switch are trusted witnesses in these cases. This does not establish physical independence from an attacker.

The model samples the readings once per second and gives them to `FaultOrAttackDetector`. It exports measured inputs, actual detector verdicts and separate simulation truth. The verdicts are not scheduled by a display script.

| Case | Expected behaviour |
|---|---|
| Seal closed, normal operation | No verdict |
| Main-tank leak | FAULT from the water imbalance |
| Seal forced open after unplanned access | PHYSICAL, with an instruction to check other causes |
| Foreign command opens the seal | ATTACK from the recorded foreign write |
| Seal opens with no corroborating event | UNKNOWN; position mismatch alone does not establish intent |
| Controller opens the seal under planned work | No verdict while command and position agree |
| Controller requests open, switch stays closed | FAULT; inspect actuator, power and switch alignment |

The added `seal_cmd` and `seal_open` inputs are optional booleans. They describe the controller command and the independent reed-switch position. If they are absent, existing single-tank simulations use their original checks. A monitored seal's intentional transfer is judged using command/position and water balance, rather than a fixed-demand outflow threshold.

## Run the model

Run this command from the repository folder:

```powershell
python "FAULT OR ATTACK.py" --rig-export "reports/rig_model.json"
```

Python starts the project CLI. `--rig-export` runs all seven planning cases and writes the resulting readings, verdicts, assumptions and volume-accounting errors to the named JSON file. It creates the parent directory if needed and replaces that file if it exists. It does not change source code or publish anything. Run it after changing the model or seal rules so the saved evidence matches the code. `--ticks`, `--inject-at` and `--seed` can vary the run; the other plant modes are separate commands.

To check the input-loss cases, misleading context and the model's volume accounting:

```powershell
python -m unittest discover -s tests -p "test_prototype.py" -v
```

Python's test runner discovers the prototype tests and prints each result. Tests write temporary CSV and JSON files that are removed afterwards; Python may also create normal bytecode cache files. They do not refresh saved benchmark results. Run these first for a fast check of this change.

Then run the project's full regression suite:

```powershell
python -m unittest discover -s tests -v
```

This includes the original simulator comparisons, command snapshots, console API tests and HAI validation when the dataset is present. It uses temporary files and caches for test work. Run it before sharing changes because a new rule must not silently break the existing demonstrations.

## What remains separate

The existing `models/tank-rig-3d.html` is still a construction illustration with scripted verdicts. Its display has not been connected to the new export. It still needs internet for its external 3D libraries. The new Python model and JSON export run offline.

The [earlier evidence sample](../models/proposals/console-evidence-sample.html) records the December 2 design. The December 12 console supersedes that sample.

These changes improve software evidence. They do not establish performance on real equipment, general accuracy against adaptive attackers, or whether a particular site can continue operating safely. Hardware calibration and independent operator review are later work.

## Verification on 2 December 2026

- Full regression suite: 66 tests passed. The stronger model-replay check then passed for all seven cases: exporting measured inputs to CSV reproduces each tick's label, culprit and reason without using the exported hidden truth.
- Input-loss exercise: 50 partial-column combinations completed without a crash across the simple and PI-valve configurations.
- Planning model: volume accounting checked over seven cases, three tank capacities and two sensor-noise seeds. Liquid remains accounted for in the two tanks and spill tray.
- Refreshed standard evaluations: 1,439/1,440 correct on the simple plant; 1,339/1,440 on the realistic plant. These headline results are unchanged.
- Healthy operation: zero verdicts over 120 simulated hours on each plant, including the existing ordinary disturbances.
- HAI rerun: 3/3 monitored tank attacks on test day 1 and 4/5 on day 2; four false-alarm events over 42 normal hours. This remains attack-detection evidence, not real fault-versus-attack validation.

The website's saved data, accuracy dashboard, learned-threshold cache and rig-model JSON were refreshed. The original console and 3D construction page were checked against the base branch and have no changes.
