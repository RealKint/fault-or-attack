"""The three scripted demonstrations shown on stage: an equipment fault, a cyberattack, and an attack disguised as
a fault. Each one is an ordinary lab drill with a fixed scenario, a short lead-in of normal running, and words for
the audience. tests/test_admin_console.py checks that every demo still gets the answer and confidence it promises.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Demo:
    id: str
    title: str
    scenario: str          # key in scenarios.KNOWN_SCENARIOS
    kind: str              # the right answer: FAULT or ATTACK
    story: str             # what is happening, in one sentence for the audience
    watch: str             # what to point at on the screen
    lead: int = 15         # seconds of normal running before it starts, so the audience sees a healthy tank first
    mode: str = "permanent"

    def as_dict(self) -> dict:
        return asdict(self)


DEMOS: tuple[Demo, ...] = (
    Demo("fault", "Equipment fault", "leak", "FAULT",
         "A pipe leaks while the pump cycles.",
         "Compare the level loss with the reported outflow. Check the readings independently."),
    Demo("attack", "Outside write", "command", "ATTACK",
         "A second computer sends commands to the pump.",
         "Compare the first outside write with the motor response. Timing alone cannot identify the sender."),
    Demo("tricky", "Sensor drift", "stealth", "ATTACK",
         "A reading drifts after a new device appears.",
         "Device timing raises suspicion. Legitimate maintenance and an unrelated sensor fault also fit."),
)

BY_ID = {d.id: d for d in DEMOS}
