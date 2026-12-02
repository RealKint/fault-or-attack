# Software work before the hardware arrives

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

The current console layout is unchanged. The new assessment is available through its API and case report. [The detailed console sample](../models/proposals/console-evidence-sample.html) is preserved as a promising design candidate for refinement. It has not been applied to the production screen. Some current network labels still display "none" when the input is missing; the UNKNOWN message and JSON report identify the unavailable fields.

These changes improve software evidence. They do not establish performance on real equipment, general accuracy against adaptive attackers, or whether a particular site can continue operating safely. Hardware calibration and independent operator review are later work.

## Verification on 2 December 2026

- Full regression suite: 66 tests passed. The stronger model-replay check then passed for all seven cases: exporting measured inputs to CSV reproduces each tick's label, culprit and reason without using the exported hidden truth.
- Input-loss exercise: 50 partial-column combinations completed without a crash across the simple and PI-valve configurations.
- Planning model: volume accounting checked over seven cases, three tank capacities and two sensor-noise seeds. Liquid remains accounted for in the two tanks and spill tray.
- Refreshed standard evaluations: 1,439/1,440 correct on the simple plant; 1,339/1,440 on the realistic plant. These headline results are unchanged.
- Healthy operation: zero verdicts over 120 simulated hours on each plant, including the existing ordinary disturbances.
- HAI rerun: 3/3 monitored tank attacks on test day 1 and 4/5 on day 2; four false-alarm events over 42 normal hours. This remains attack-detection evidence, not real fault-versus-attack validation.

The website's saved data, accuracy dashboard, learned-threshold cache and rig-model JSON were refreshed. The original console and 3D construction page were checked against the base branch and have no changes.
