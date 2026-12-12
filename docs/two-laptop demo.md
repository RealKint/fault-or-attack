# Two-laptop demo: control system vs hacker

> **Only one laptop, or short on time?** `python "FAULT OR ATTACK.py" --stage` runs the whole DCS story (attack,
> defence, attack again) from one command with a step-by-step menu. Use this page when you want a real second laptop
> as the hacker.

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

**Or show the DCS path (OPC UA).** This is how a real terminal would be read: the plant runs on a DCS, and the
console only reads it. Both laptops need `python -m pip install asyncua` once. On the control laptop, two terminals:

```bash
python "FAULT OR ATTACK.py" --dcs --opcua-host 0.0.0.0
```
```bash
python "FAULT OR ATTACK.py" --admin --opcua
```
- `--dcs --opcua-host 0.0.0.0` runs the simulated DCS (port 4840) and lets the hacker laptop reach it.
- `--admin --opcua` is the console reading the DCS, read-only. Wait about two minutes before attacking, so the
  detector has learned normal running.

## Hacker laptop
```bash
python "FAULT OR ATTACK.py" --hacker 192.168.1.50
```
Use the control laptop's address. A menu opens:

```
 1) Find the control systems (scan)      <- start here
 2) Read the tank PLC (Modbus)            (shows Modbus has no login)
 3) Read the DCS tags (OPC UA)            (shows the DCS was set up with no login)
 4) Force the pump ON                     (Modbus: control room goes ATTACK)
 5) Release the pump
 6) Overfill the tank (setpoint 98%)
 7) Put the setpoint back
 8) Flood the PLC (20 s)
 9) Force the pump ON through the DCS     (OPC UA: control room goes ATTACK)
10) Release the pump
11) Overfill the tank through the DCS     (control room goes ATTACK: the DCS logs who wrote it)
12) Put the setpoint back
13) Flood the DCS (20 s)                  (control room goes ATTACK: denial of service)
16) Silence the tank alarms               (control room goes ATTACK: alarm suppression)
17) Put the alarms back in service
14) Send a spoofed sensor reading         (needs --rig on the control laptop)
15) Run the whole attack demo
 0) Quit
```

One-shot form, if you would rather type a command than use the menu:
```bash
python "FAULT OR ATTACK.py" --hacker 192.168.1.50 --do probe
python "FAULT OR ATTACK.py" --hacker 192.168.1.50 --do pump-on
python "FAULT OR ATTACK.py" --hacker 192.168.1.50 --do dcs-pump-on
```

## Suggested script (about 3 minutes)
1. **Scan (menu 1).** "The hacker just found the control system on the Wi-Fi."
2. **Read the PLC (menu 2)**, or on the DCS path **read the DCS tags (menu 3).** "No password: it trusts anyone who
   can reach it." Show the live level.
3. **Force the pump on (menu 4, or menu 9 on the DCS path).** Turn to the control laptop: **ATTACK**, with the BruCERT
   steps and the MITRE technique. "The controller still thinks the pump is off. In a real tank this is an overfill."
4. **Release the pump (menu 5, or menu 10)** so the tank recovers.
5. If the rig is running, **spoof a reading (menu 14).** The console refuses it and raises ATTACK, because the
   reading came from a machine that is not the trusted rig.
6. On the DCS path, **silence the alarms (menu 16), then force the pump (menu 9).** "This is what real attackers
   do: hide the alarm first, then act." The console says **ATTACK, Alarm suppression** before the tank is anywhere
   near full; later the operator's screen alarm reads *none* while the high-high switch has tripped, and the alarm
   list shows the hidden high-level alarm as **SUPPRESSED**. Release with menu 10 and 17.
7. Close on the safety point: the hardwired float switch on the pump's power is what actually stops the overfill;
   the detector's job is to tell the control room this is an attack, not a fault.

### Then show the defence (DCS path, about 1 more minute)
Restart the control laptop's DCS in secure mode, and have the console log in:
```bash
python "FAULT OR ATTACK.py" --dcs --opcua-host 0.0.0.0 --secure --opcua-password CONSOLE_PW
```
```bash
python "FAULT OR ATTACK.py" --admin --opcua --opcua-password CONSOLE_PW
```
On the hacker laptop, run **menu 3 or 9 again**: "REFUSED: this DCS only accepts encrypted connections with a login."
Say: "Same protocol, same attack. The only change is three settings: encryption, no anonymous login, and a console
account that can only read." To go one step further, start the hacker with `--opcua-password CONSOLE_PW` (a stolen
password): it can read the tags but forcing the pump is still refused, because that account is read-only.

On the DCS path, an overfill (menu 11) looks normal to physics (the controller obeys the new setpoint); it is caught
because the DCS logs that someone who is not an authorised engineer changed it. If asked: a real DCS needs that kind
of audit log, or a network tap, for this.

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
