# Console evidence sample

**Status: promising sample for further refinement.** It has not replaced the current console.

Open [the interactive sample](console-evidence-sample.html) in a browser. It is self-contained and works offline. The Case selector switches between a partial recording, a suspected attack and healthy running. The View selector compares the current display with the proposed correction. These example states were produced by the Python detector; they are not live plant readings.

The sample keeps the existing console layout and explores two changes:

- Show unavailable network inputs and pump status without presenting them as zero events or a stopped pump.
- Show the evidence basis, other possible causes, missing inputs and the next checks beside the verdict.

The operational controls are layout examples. This file does not connect to the console server or change a plant. The production page remains `fault_or_attack/admin/console.html`.
