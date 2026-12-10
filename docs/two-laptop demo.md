# Two-laptop demo: control system vs hacker

One laptop is the **control room**. The other is the **hacker**. They sit on the same Wi-Fi, and the audience
watches the hacker attack a control system it has no password for, while the control room turns red and names it.

Nothing here touches the internet: the hacker tool refuses any address that is not this laptop or a private-LAN
address (192.168.x.x, 10.x.x.x, 172.16-31.x). Only ever point it at your own control laptop.

## Before the day
- Both laptops have Python 3.10+ and a copy of this project.
- Both are on the **same Wi-Fi** (a phone hotspot is fine; no internet needed).
- Find the **control laptop's address**: on Windows, `ipconfig` and read the IPv4 Address (like `192.168.1.50`);
  on macOS, System Settings > Wi-Fi > Details. You can also just read it off the control console: it prints the
  rig address when you start with `--rig`, and the hacker's `1) scan` will confirm it.

## Control laptop
Pick how the plant is presented. You can run both at once.

```bash
python "FAULT OR ATTACK.py" --admin --modbus --host 0.0.0.0 --password demo
```
- `--modbus` puts the tank's PLC on the network (port 5020) with a decoy PLC (5021).
- `--host 0.0.0.0 --password demo` lets the other laptop **see the web console** too, if you want to show it on a
  projector from either machine. For the attack itself you do **not** need this; the hacker reaches the PLC directly.
- Add `--rig` as well to also accept live rig readings (port 8810) and let the hacker spoof a sensor.

Open the console on the control laptop at `http://127.0.0.1:8800` and keep it on screen.

## Hacker laptop
```bash
python "FAULT OR ATTACK.py" --hacker 192.168.1.50
```
Use the control laptop's address. A menu opens:

```
 1) Find the control systems (scan)      <- start here
 2) Read the tank PLC                     (shows Modbus has no login)
 3) Force the pump ON                     (control room goes ATTACK)
 4) Release the pump
 5) Overfill the tank (setpoint 98%)
 6) Put the setpoint back
 7) Flood the PLC (20 s)
 8) Send a spoofed sensor reading         (needs --rig on the control laptop)
 9) Run the whole attack demo
 0) Quit
```

One-shot form, if you would rather type a command than use the menu:
```bash
python "FAULT OR ATTACK.py" --hacker 192.168.1.50 --do scan
python "FAULT OR ATTACK.py" --hacker 192.168.1.50 --do pump-on
```

## Suggested script (about 3 minutes)
1. **Scan (menu 1).** "The hacker just found the control system on the Wi-Fi."
2. **Read the PLC (menu 2).** "No password. Modbus trusts anyone who can reach it." Show the live level.
3. **Force the pump on (menu 3).** Turn to the control laptop: **ATTACK, Command injection**, with the BruCERT
   steps and the MITRE technique. "The controller still thinks the pump is off. In a real tank this is an overfill."
4. **Release the pump (menu 4)** so the tank recovers.
5. If the rig is running, **spoof a reading (menu 8).** The console refuses it and raises ATTACK, because the
   reading came from a machine that is not the trusted rig.
6. Close on the safety point: the hardwired float switch on the pump's power is what actually stops the overfill;
   the detector's job is to tell the control room this is an attack, not a fault.

## If the hacker laptop finds nothing
- Both laptops on the same Wi-Fi? Some guest networks block device-to-device traffic; use a phone hotspot.
- Right IP? Re-check with `ipconfig` on the control laptop.
- A firewall prompt on the control laptop the first time you run `--modbus`: allow Python on private networks.
- You can always rehearse the whole thing on **one** laptop: run the console, then `python "FAULT OR ATTACK.py"
  --hacker` (it targets 127.0.0.1), and the attacks come from 127.0.0.66 so the console still sees "another machine".

## Safety and the law (see the Brunei OT Incident Playbook)
These tools only reach your own laptop or your own private Wi-Fi, never the internet. Unauthorised access to a
computer is an offence under Brunei's Computer Misuse Act (Chapter 194). Never run them against a real plant, a
company network, or any system that is not your own demo rig.
