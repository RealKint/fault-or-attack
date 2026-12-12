"""Command-line options and the interactive menu shown when you just press Run."""

from __future__ import annotations

import argparse
import random
from dataclasses import replace

from pathlib import Path

from .config import PROJECT_DIR, Config, realistic
from .evaluation import (print_eval, print_healthy, print_it, print_mixed, print_physical, print_single, print_stress,
                         print_sweep, print_table)
from .hai_validation import HaiDataError, hai_main
from .learning import learn_from_normal
from .live_demo import animate_live
from .plant import TankSimulator
from .plots import plot_all, plot_dashboard, plot_single
from .scenarios import (ALARM_SCENARIOS, ATTACKS, ELECTRICAL_SCENARIOS, FAULTS, HUMAN_SCENARIOS, MODES, REPLAYS,
                        SCENARIOS)
from .web_export import export_web


def _project_path(path: str) -> str:
    """A relative path that does not exist where you started the program is looked up in the project folder."""
    p = Path(path)
    return path if p.is_absolute() or p.exists() else str(PROJECT_DIR / p)


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description="Tank level control loop with injectable faults and cyberattacks, "
                                            "plus a FAULT-or-ATTACK detector.")
    p.add_argument("--fault", choices=list(FAULTS) + list(ELECTRICAL_SCENARIOS) + list(HUMAN_SCENARIOS),
                   help="fault to inject ('relay' = pump relay welded shut, simple plant only)")
    p.add_argument("--attack", choices=list(ATTACKS) + [k for k, s in ALARM_SCENARIOS.items() if s.kind == "ATTACK"],
                   help="cyberattack to launch ('suppress' = shelve the level alarms, then overfill)")
    p.add_argument("--mode", choices=MODES, default="permanent", help="how long the fault or attack lasts")
    p.add_argument("--backup", action="store_true", help="add a second, healthy, hard-wired level sensor")
    p.add_argument("--all", action="store_true", help="run every fault and attack, with and without the backup sensor")
    p.add_argument("--eval", type=int, metavar="SEEDS", help="score the detector over this many random seeds")
    p.add_argument("--stress", action="store_true",
                   help="stress test against an adaptive attacker who forges every networked signal consistently, "
                        "with the hard-wired witness check off and on (scored apart from the headline accuracy; "
                        "--eval SEEDS sets the seeds, default 20; --realistic for the PID plant)")
    p.add_argument("--physical", action="store_true",
                   help="score the physical side: corrosion, water ingress, theft, valve forced by hand, safety bypass, "
                        "insider tampering, drone strike, planned work (--eval SEEDS sets the seeds, default 10; "
                        "--realistic for the PID plant)")
    p.add_argument("--sweep", action="store_true",
                   help="physical side: detection curve for corrosion leaks, theft and water ingress at a range of "
                        "sizes and start times (--eval SEEDS, default 10)")
    p.add_argument("--mixed", action="store_true",
                   help="physical side: two events at once, such as an attack with a theft or a drone during planned "
                        "work (--eval SEEDS, default 10)")
    p.add_argument("--it", action="store_true",
                   help="office IT incidents (the Colonial Pipeline question): IT hit with the plant fine, an IT hit "
                        "that spreads to the control network, and a fault during an IT incident (--eval SEEDS, default 10)")
    p.add_argument("--healthy", type=int, metavar="HOURS",
                   help="count false alarms over this many healthy hours with rain, gas-detector tests, planned visits "
                        "and the daily temperature swing")
    p.add_argument("--dashboard", action="store_true",
                   help="score both plants and draw a one-page accuracy dashboard "
                        "(saved to accuracy_dashboard.png; --save to choose, --plot to open a window)")
    p.add_argument("--ticks", type=int, default=160, help="length of the run in seconds")
    p.add_argument("--inject-at", type=int, default=40, help="second at which the fault or attack starts")
    p.add_argument("--seed", type=int, default=1, help="random seed for sensor noise")
    p.add_argument("--plot", action="store_true", help="show graphs in a window")
    p.add_argument("--save", metavar="FILE", help="save graphs to an image file (.png), or with --live an animation (.gif)")
    p.add_argument("--live", action="store_true", help="animated demo: watch the tank and the detector second by second")
    p.add_argument("--mystery", action="store_true",
                   help="live demo with the scenario hidden until the detector decides "
                        "(picks a random fault or attack if you do not name one)")
    p.add_argument("--speed", type=float, default=8.0, help="live demo speed in plant seconds per real second")
    p.add_argument("--realistic", action="store_true",
                   help="plant closer to the real HAI testbed: PID valve with lag, rounded readings, correlated noise")
    p.add_argument("--hai", nargs="?", const="data/hai/test1.csv", metavar="TEST.csv",
                   help="validate on REAL data from the public HAI 22.04 dataset (default: data/hai/test1.csv)")
    p.add_argument("--hai-train", default="data/hai/train1.csv", metavar="TRAIN.csv",
                   help="HAI normal-only file used to learn thresholds (default: data/hai/train1.csv)")
    p.add_argument("--web", action="store_true",
                   help="record every demonstration for the website (writes web/data.js; open web/index.html). "
                        "Use --eval SEEDS to change how many seeds the results section scores (default 20)")
    p.add_argument("--rig-model", metavar="FILE.json",
                   help="run the seven two-tank planning cases (rig_model.py) through the real detector and export "
                        "readings, verdicts and assumptions; uses --ticks, --inject-at and --seed. No hardware needed")
    adm = p.add_argument_group("admin console (control-room screen in your browser)")
    adm.add_argument("--admin", action="store_true",
                     help="start the admin console: live readings, the detector's verdicts, incidents to acknowledge "
                          "and resolve, and a lab panel for drills. Open the address it prints in a browser")
    adm.add_argument("--replay-csv", metavar="FILE.csv",
                     help="with --admin: play back recorded plant readings instead of the simulator")
    adm.add_argument("--columns", metavar="ours=theirs,...",
                     help="with --replay-csv: map your file's column names, e.g. sensor=LIT101,pump_cmd=P101")
    adm.add_argument("--make-sample", metavar="FILE.csv",
                     help="write a simulated run (pick it with --fault/--attack) as a CSV the console can replay")
    adm.add_argument("--port", type=int, default=8800, help="with --admin: web port (default 8800)")
    adm.add_argument("--host", default="127.0.0.1",
                     help="with --admin: 0.0.0.0 lets other computers connect (then --password is required)")
    adm.add_argument("--password", help="with --admin: ask for this password in the browser")
    adm.add_argument("--no-backup", action="store_true",
                     help="with --admin: simulate a tank WITHOUT backup sensor B (it is fitted by default)")
    adm.add_argument("--no-log", action="store_true", help="with --admin: do not write the audit log to admin_logs/")
    adm.add_argument("--verify-log", nargs="?", const="", metavar="FILE",
                     help="check a console evidence log has not been changed (default: the newest in admin_logs/)")
    adm.add_argument("--expect", metavar="FINGERPRINT",
                     help="with --verify-log: a fingerprint copied earlier (e.g. from an incident report) that the "
                          "log must still contain")
    mbg = p.add_argument_group("Modbus lab (real Modbus TCP on this laptop only)")
    mbg.add_argument("--modbus", action="store_true",
                     help="with --admin: the tank's PLC also answers real Modbus TCP on --modbus-port, with a decoy "
                          "PLC on the next port")
    mbg.add_argument("--modbus-port", type=int, default=5020, help="tank PLC port (default 5020; decoy = port + 1)")
    mbg.add_argument("--modbus-attack", choices=("scan", "pump", "fill", "flood"),
                     help="lab-only attack on the console started with --admin --modbus (run it in a second terminal)")
    mbg.add_argument("--from", dest="from_ip", default=None,
                     help="the sender's own address. With --modbus-attack: 127.0.0.66 = an unknown machine "
                          "(default); 127.0.0.1 = a compromised engineering workstation (a known host). "
                          "With --fake-rig: send from this address (e.g. 127.0.0.66 to play a spoofer)")
    mbg.add_argument("--duration", type=float, default=90.0, help="with --modbus-attack: seconds to hold the attack")
    rgg = p.add_argument_group("live rig (runlinc sends one reading a second over Wi-Fi)")
    rgg.add_argument("--rig", action="store_true",
                     help="with --admin: judge the live rig instead of the simulator; readings arrive on --rig-port")
    rgg.add_argument("--rig-port", type=int, default=8810, help="port the rig sends its readings to (default 8810)")
    rgg.add_argument("--rig-token", help="shared secret the rig must send with every reading (optional)")
    rgg.add_argument("--rig-from", metavar="IP", help="only trust readings from this address (default: the first sender)")
    rgg.add_argument("--rig-empty-cm", type=float,
                     help="ultrasonic sensor to the tank bottom, in cm (if the rig sends distance_cm, not level)")
    rgg.add_argument("--rig-full-cm", type=float, help="ultrasonic sensor to the 'full' mark, in cm")
    rgg.add_argument("--fake-rig", nargs="?", const="http://127.0.0.1:8810/rig", metavar="URL",
                     help="no hardware yet: send simulated rig readings to a console started with --admin --rig "
                          "(add --fault/--attack for a scenario)")
    hkg = p.add_argument_group("hacker laptop (attack a control system over your own Wi-Fi)")
    hkg.add_argument("--hacker", nargs="?", const="127.0.0.1", metavar="IP",
                     help="open the hacker menu against a control laptop at IP (default 127.0.0.1, this laptop)")
    hkg.add_argument("--do", dest="hacker_do",
                     choices=("probe", "read", "pump-on", "pump-off", "overfill", "reset-fill", "flood",
                              "dcs-read", "dcs-pump-on", "dcs-pump-off", "dcs-overfill", "dcs-reset-fill",
                              "dcs-flood", "dcs-silence", "dcs-unsilence", "spoof", "auto"),
                     help="with --hacker: run one action and exit instead of opening the menu")
    hkg.add_argument("--level", type=float, default=98.0,
                     help="with --hacker --do overfill/spoof: the fake level in %% (default 98)")
    oug = p.add_argument_group("OPC UA (how the detector reads a real DCS; needs: python -m pip install asyncua)")
    oug.add_argument("--stage", action="store_true",
                     help="the stage demo: simulated DCS + console + a step-by-step hacker menu (attack, turn on the "
                          "defence, attack again) from ONE command, on one laptop. Uses --opcua-port and --port")
    oug.add_argument("--dcs", action="store_true",
                     help="run a simulated DCS: the tank published as OPC UA tags (add --fault/--attack for a scenario; "
                          "it starts at --inject-at, default 120 s)")
    oug.add_argument("--opcua", nargs="?", const="", metavar="URL",
                     help="with --admin: read the tank from a DCS over OPC UA, read-only (default: the simulated DCS "
                          "on this laptop). With --opcua-attack: the DCS to attack")
    oug.add_argument("--opcua-host", default="127.0.0.1",
                     help="with --dcs: address to listen on (0.0.0.0 = reachable from your Wi-Fi; default this laptop)")
    oug.add_argument("--opcua-port", type=int, default=4840,
                     help="with --dcs or --hacker: OPC UA port (default 4840)")
    oug.add_argument("--opcua-tags", metavar="MAP",
                     help="with --admin --opcua: tag map for a real DCS, a .json file or "
                          "field=nodeid pairs, e.g. sensor=ns=3;s=TK101_LVL,pump_cmd=ns=3;s=TK101_P_CMD")
    oug.add_argument("--opcua-attack", choices=("browse", "pump-on", "pump-off", "overfill", "reset-fill", "flood",
                                               "silence", "unsilence"),
                     help="lab-only attack on the simulated DCS (run it in another terminal)")
    oug.add_argument("--secure", action="store_true",
                     help="with --dcs: the defence. Encrypted connections only, no anonymous login, a read-only "
                          "'console' account (needs --opcua-password) and an optional 'engineer' account")
    oug.add_argument("--opcua-password", metavar="PASSWORD",
                     help="the 'console' account's password. With --dcs --secure: sets it. With --admin --opcua: "
                          "log in to a secured DCS. With --opcua-attack/--hacker: play a hacker who stole it")
    oug.add_argument("--opcua-user", default="console",
                     help="with --admin --opcua or --opcua-attack: account to log in as (default console)")
    oug.add_argument("--engineer-password", metavar="PASSWORD",
                     help="with --dcs --secure: password of the 'engineer' account, the only one that may write")
    args = p.parse_args(argv)
    if (args.secure or args.engineer_password) and not args.dcs:
        p.error("--secure and --engineer-password go with --dcs (they set up the DCS). The console and the attacker "
                "only need --opcua-password to log in")
    if args.expect and args.verify_log is None:
        p.error("--expect goes with --verify-log")
    if args.verify_log is not None:
        _verify_log(p, args.verify_log, args.expect)
        return
    if args.rig_model:
        _rig_model(p, args)
        return
    if args.stage:
        from .opcua.stage import run_stage
        try:
            run_stage(realistic(Config()) if args.realistic else None, args.opcua_port, args.port)
        except RuntimeError as e:
            p.error(str(e))
        except OSError as e:
            p.error(f"cannot start the stage demo: {e} (is a console, DCS or another stage demo already running on "
                    f"ports {args.port}, {args.opcua_port} or {args.opcua_port + 1}?)")
        return
    if args.dcs:
        _dcs(p, args, argv)
        return
    if args.opcua_attack:
        from .opcua.attacker import run as opcua_attack
        try:
            opcua_attack(args.opcua_attack, args.opcua or None, level=args.level, user=args.opcua_user,
                         password=args.opcua_password)
        except (ValueError, ConnectionError, RuntimeError) as e:
            p.error(str(e))
        return
    if args.opcua is not None and not args.admin:
        p.error("--opcua goes with --admin (read a DCS) or --opcua-attack: "
                "python \"FAULT OR ATTACK.py\" --admin --opcua")
    if args.hacker:
        from .hacker import do as hacker_do, menu as hacker_menu
        try:
            if args.hacker_do:
                hacker_do(args.hacker_do, args.hacker, modbus_port=args.modbus_port, rig_port=args.rig_port,
                          level=args.level, opcua_port=args.opcua_port, opcua_password=args.opcua_password)
            else:
                hacker_menu(args.hacker, modbus_port=args.modbus_port, rig_port=args.rig_port,
                            opcua_port=args.opcua_port, opcua_password=args.opcua_password)
        except (ValueError, OSError, RuntimeError) as e:
            p.error(str(e))
        except KeyboardInterrupt:
            print("\nStopped.")
        return
    if args.modbus_attack:
        from .modbus.attacker import run as modbus_attack
        try:
            modbus_attack(args.modbus_attack, port=args.modbus_port, decoy_port=args.modbus_port + 1,
                          source_ip=args.from_ip, duration=args.duration)
        except (ValueError, ConnectionError) as e:
            p.error(str(e))
        except KeyboardInterrupt:
            print("\nStopped.")
        return
    if args.fake_rig:
        from .rig import fake_rig
        try:
            fake_rig(args.fake_rig, args.fault or args.attack, args.seed, args.from_ip, token=args.rig_token)
        except ConnectionError as e:
            p.error(str(e))
        except KeyboardInterrupt:
            print("\nStopped.")
        return
    if args.modbus and not args.admin:
        p.error("--modbus goes with --admin: python \"FAULT OR ATTACK.py\" --admin --modbus")
    if args.rig and not args.admin:
        p.error("--rig goes with --admin: python \"FAULT OR ATTACK.py\" --admin --rig")
    if args.admin or args.make_sample:
        _admin(p, args, argv)
        return
    if args.eval is not None and args.eval < 1:
        p.error("--eval needs at least 1 seed")
    if args.web:
        clashing = [flag for flag, used in (
            ("--fault", args.fault), ("--attack", args.attack), ("--all", args.all), ("--live", args.live),
            ("--mystery", args.mystery), ("--dashboard", args.dashboard), ("--realistic", args.realistic),
            ("--backup", args.backup), ("--mode", args.mode != "permanent"), ("--seed", args.seed != 1),
            ("--ticks", args.ticks != 160), ("--inject-at", args.inject_at != 40), ("--save", args.save),
            ("--plot", args.plot), ("--hai", args.hai)) if used]
        if clashing:
            p.error(f"--web always records every scenario on both plants with the standard settings, so it "
                    f"cannot be combined with {', '.join(clashing)}. Only --eval SEEDS can be added.")
        export_web(seeds=3, eval_seeds=args.eval or 20)
        return
    if args.hai:
        args.hai, args.hai_train = _project_path(args.hai), _project_path(args.hai_train)
        for path in (args.hai_train, args.hai):
            try:
                open(path).close()
            except OSError:
                p.error(f"cannot open {path}. Download HAI 22.04 from https://github.com/icsdataset/hai "
                        "into data/hai/ (train1.csv, test1.csv, test2.csv).")
        try:
            hai_main(args.hai_train, args.hai)
        except HaiDataError as problem:
            p.error(str(problem))
        return
    if args.fault and args.attack:
        p.error("choose either --fault or --attack, not both")
    if args.mystery:
        args.live = True
        if not (args.fault or args.attack):
            args.attack = random.choice(list(SCENARIOS))   # a surprise; FAULTS keys work here too
    if args.live:
        if args.all or args.eval is not None:
            p.error("--live shows one scenario: use it with --fault or --attack, not --all or --eval")
        if args.speed <= 0:
            p.error("--speed must be more than 0")
        if args.save and not args.save.lower().endswith(".gif"):
            p.error("with --live, --save records an animation: give it a .gif file name")

    try:
        cfg = Config(ticks=args.ticks, inject_at=args.inject_at)
    except ValueError as e:
        p.error(str(e))
    if args.dashboard:
        ignored = [flag for flag, used in (("--live", args.live), ("--all", args.all), ("--fault", args.fault),
                                           ("--attack", args.attack), ("--realistic", args.realistic),
                                           ("--backup", args.backup), ("--mode", args.mode != "permanent"),
                                           ("--seed", args.seed != 1)) if used]
        if ignored:
            p.error(f"--dashboard always scores every scenario on BOTH plants, every duration mode and backup "
                    f"on/off, so it cannot be combined with {', '.join(ignored)}. Use --eval SEEDS to change the "
                    "number of seeds, --save or --plot for the output.")
        if args.save and not args.save.lower().endswith((".png", ".pdf", ".svg")):
            p.error("with --dashboard, --save needs a .png, .pdf or .svg file name")
        seeds = args.eval or 20
        real_cfg = learn_from_normal(realistic(cfg))
        if cfg.inject_at < max(cfg.replay_match, real_cfg.replay_match):
            p.error(f"the replay attack needs at least {real_cfg.replay_match} healthy seconds to record")
        print(f"Scoring both plants over {seeds} seeds. This takes a few minutes...")
        simple_res = print_eval(cfg, seeds)
        real_res = print_eval(real_cfg, seeds)
        save = args.save or (None if args.plot else str(PROJECT_DIR / "accuracy_dashboard.png"))
        plot_dashboard(simple_res, real_res, show=args.plot, save=save)
        return
    if args.realistic:
        # Thresholds for natural repeats are learned from healthy runs only (never the test seeds).
        cfg = learn_from_normal(realistic(cfg))
        print(f"Realistic plant: learned from 3 healthy hours -> stuck sensor after {cfg.flatline_ticks} "
              f"identical readings, replay after {cfg.replay_match} repeated readings.")
    runs_replay = args.attack in REPLAYS or args.all or args.eval is not None
    if runs_replay and cfg.inject_at < cfg.replay_match:
        p.error(f"the replay attack needs at least {cfg.replay_match} healthy seconds to record: "
                f"use --inject-at {cfg.replay_match} or more")
    want_plot = args.plot or args.save

    if args.stress:
        print_stress(cfg, args.eval or 20)
        return

    if args.physical:
        print_physical(cfg, args.eval or 10)
        return

    if args.sweep:
        print_sweep(cfg, args.eval or 10)
        return

    if args.mixed:
        print_mixed(cfg, args.eval or 10)
        return

    if args.it:
        print_it(cfg, args.eval or 10)
        return

    if args.healthy is not None:
        print_healthy(cfg, args.healthy)
        return

    if args.eval is not None:
        print_eval(cfg, args.eval)
        return

    if args.all:
        print_table(cfg, args.mode, args.seed)
        if want_plot:
            plot_all(cfg, args.mode, args.seed, args.plot, args.save)
        return

    sim = TankSimulator(cfg, args.fault or args.attack, args.mode, args.backup, args.seed)
    records = sim.run()
    if args.live:
        if not args.mystery:
            print_single(sim, records)
        animate_live(sim, records, show=not args.save, save=args.save, speed=args.speed, mystery=args.mystery)
        return
    print_single(sim, records)
    if want_plot:
        plot_single(sim, records, args.plot, args.save)


def _rig_model(p: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """--rig-model: Azhan's two-tank planning model, every case through the real detector, exported as JSON."""
    clashes = [flag for flag, used in (("--admin", args.admin), ("--web", args.web), ("--realistic", args.realistic),
                                       ("--fault", args.fault), ("--attack", args.attack), ("--all", args.all),
                                       ("--eval", args.eval is not None), ("--live", args.live),
                                       ("--rig", args.rig), ("--replay-csv", args.replay_csv)) if used]
    if clashes:
        p.error("--rig-model runs its own two-tank model; it cannot be combined with " + ", ".join(clashes))
    from .rig_model import export_rig
    try:
        report = export_rig(args.rig_model, args.ticks, args.inject_at, args.seed)
    except (ValueError, OSError) as error:
        p.error(str(error))
    for case in report["cases"].values():
        first = case["first_firm_verdict"]
        answer = f"{first['label']}: {first['culprit']} at {first['tick']} s" if first else "no firm verdict"
        print(f"{case['name']}: {answer}; mass error {case['max_mass_error_l']:.2e} L")
    print(f"Wrote {args.rig_model}. These are simulated results, not hardware validation.")


def _verify_log(p: argparse.ArgumentParser, path: str, expect: str | None) -> None:
    """--verify-log: walk the evidence log's hash chain (evidence.py). Exit code 0 = intact, 1 = tampered."""
    from .evidence import newest, verify
    if not path:
        found = newest(PROJECT_DIR / "admin_logs")
        if found is None:
            p.error("no evidence log in admin_logs/ yet: start the console with --admin first, or give a FILE")
        path = str(found)
    result = verify(path, expect)
    print(f"Evidence log: {path}")
    print(result["message"])
    if not result["ok"]:
        raise SystemExit(1)


def _admin(p: argparse.ArgumentParser, args: argparse.Namespace, argv: list[str] | None) -> None:
    from .admin.server import DEFAULT_LOG_DIR, build, parse_columns, serve
    from .admin.sources import write_sample_csv
    from .opcua.tags import parse_tag_map

    given = argv if argv is not None else __import__("sys").argv[1:]
    cfg = Config()
    if args.realistic:
        cfg = learn_from_normal(realistic(cfg))
    if args.make_sample:
        if args.admin:
            p.error("--make-sample writes a file and stops; run --admin --replay-csv FILE afterwards")
        try:
            cfg = replace(cfg, ticks=args.ticks, inject_at=args.inject_at)
            n = write_sample_csv(args.make_sample, cfg, args.fault or args.attack, args.seed,
                                 backup=not args.no_backup, mode=args.mode)
        except (ValueError, OSError) as e:
            p.error(str(e))
        print(f"Wrote {n} seconds to {args.make_sample}. Replay it with:")
        print(f'  python "FAULT OR ATTACK.py" --admin --replay-csv {args.make_sample}'
              + (" --realistic" if args.realistic else ""))
        return
    if args.fault or args.attack:
        p.error("--admin starts a healthy plant; start faults and attacks from the console's lab panel")
    # The live demo's default speed is 8x; a control-room screen runs in real time unless asked otherwise.
    speed = args.speed if any(a == "--speed" or a.startswith("--speed=") for a in given) else 1.0
    if not 0.1 <= speed <= 50:
        p.error("--speed must be between 0.1 and 50 for the console")
    try:
        engine = build(cfg, args.replay_csv, parse_columns(args.columns), speed=speed,
                       backup=not args.no_backup, seed=args.seed, log_dir=None if args.no_log else DEFAULT_LOG_DIR,
                       modbus_port=args.modbus_port if args.modbus else None,
                       rig=None if not args.rig else {
                           "port": args.rig_port, "token": args.rig_token, "trusted": args.rig_from,
                           "empty_cm": args.rig_empty_cm, "full_cm": args.rig_full_cm,
                           "record_dir": None if args.no_log else PROJECT_DIR / "rig_logs"},
                       opcua=None if args.opcua is None else {
                           "url": args.opcua or None, "tags": parse_tag_map(args.opcua_tags),
                           "record_dir": None if args.no_log else PROJECT_DIR / "opcua_logs",
                           "user": args.opcua_user, "password": args.opcua_password})
    except (ConnectionError, RuntimeError) as e:
        p.error(str(e))
    except OSError as e:
        p.error(f"cannot start: {e}" + (f" (is port {args.modbus_port} or {args.modbus_port + 1} already in use?)"
                                         if args.modbus else f" (is port {args.rig_port} already in use?)"
                                         if args.rig else ""))
    except ValueError as e:
        p.error(str(e))
    try:
        serve(engine, args.host, args.port, args.password)
    except OSError as e:
        p.error(f"cannot start the web server on {args.host}:{args.port}: {e}")


def _dcs(p: argparse.ArgumentParser, args: argparse.Namespace, argv: list[str] | None) -> None:
    """--dcs: the simulated DCS on OPC UA, until Ctrl+C."""
    from .opcua.dcs import serve_dcs
    given = argv if argv is not None else __import__("sys").argv[1:]
    if args.admin:
        p.error("--dcs runs on its own; start the console in a second terminal with --admin --opcua")
    cfg = realistic(Config()) if args.realistic else Config()
    # The console reading the DCS needs a stretch of normal running first, so a scenario starts at 120 s by default.
    inject_at = args.inject_at if any(a == "--inject-at" or a.startswith("--inject-at=") for a in given) else 120
    try:
        serve_dcs(replace(cfg, inject_at=inject_at), args.opcua_host, args.opcua_port, args.fault or args.attack,
                  args.mode, backup=not args.no_backup, seed=args.seed, secure=args.secure,
                  console_password=args.opcua_password, engineer_password=args.engineer_password)
    except (RuntimeError, ValueError) as e:
        p.error(str(e))
    except OSError as e:
        p.error(f"cannot start the DCS on port {args.opcua_port}: {e} (is it already running?)")


def _ask(prompt: str, choices: list[str]) -> int | None:
    """Show numbered choices and return the index picked, or None to go back."""
    for i, text in enumerate(choices, start=1):
        print(f"   {i:>2}. {text}")
    while True:
        answer = input(f"{prompt} (number, or Enter to go back): ").strip()
        if not answer:
            return None
        if answer.isdigit() and 1 <= int(answer) <= len(choices):
            return int(answer) - 1
        print(f"   Please type a number from 1 to {len(choices)}.")


def _pick_scenario() -> str | None:
    keys = list(SCENARIOS)
    labels = [f"{SCENARIOS[k].name}  ({SCENARIOS[k].kind.lower()})" for k in keys]
    print("\n Which fault or attack?")
    i = _ask(" Scenario", labels)
    return None if i is None else keys[i]


def _scenario_flag(key: str) -> list[str]:
    return ["--fault", key] if key in FAULTS else ["--attack", key]


def menu() -> None:
    """Interactive menu, so every feature is reachable from an IDE's Run button."""
    try:
        _menu_loop()
    except (EOFError, KeyboardInterrupt):
        print()                         # no keyboard input available, or Ctrl+C
        print("Bye.")


def _menu_loop() -> None:
    realistic_plant = False
    items = [
        "Live demo: watch one fault or attack and the detector decide (opens a window)",
        "Mystery demo: a random fault or attack, hidden until the detector decides",
        "Run one fault or attack and show its graphs",
        "Run every fault and attack: results table + overview picture (fault_or_attack_grid.png)",
        "Accuracy dashboard for both plants (takes a few minutes; saves accuracy_dashboard.png)",
        "Check against REAL plant data (HAI dataset, test day 1 and 2)",
        "Build the website (records every demonstration; takes a few minutes)",
        "Admin console: control-room screen in your browser (http://127.0.0.1:8800)",
        "Switch plant: simple on/off pump  <->  realistic PID valve",
    ]
    while True:
        plant = "realistic (PID valve, like the real HAI testbed)" if realistic_plant else "simple (on/off pump)"
        print("\n" + "=" * 70)
        print(" FAULT OR ATTACK?   Is the tank's problem a broken part or a cyberattack?")
        print(f" Plant: {plant}")
        print("=" * 70)
        choice = _ask(" Choose", items + ["Quit"])
        if choice is None or choice == len(items):
            print("Bye.")
            return
        plant_flag = ["--realistic"] if realistic_plant else []
        runs: list[list[str]] = []
        if choice == 0:
            key = _pick_scenario()
            if key:
                runs = [_scenario_flag(key) + ["--live"] + plant_flag]
        elif choice == 1:
            runs = [["--mystery"] + plant_flag]
        elif choice == 2:
            key = _pick_scenario()
            if key:
                runs = [_scenario_flag(key) + ["--plot"] + plant_flag]
        elif choice == 3:
            runs = [["--all", "--save", str(PROJECT_DIR / "fault_or_attack_grid.png")] + plant_flag]
        elif choice == 4:
            runs = [["--dashboard"]]
        elif choice == 5:
            runs = [["--hai"], ["--hai", "data/hai/test2.csv"]]
        elif choice == 6:
            runs = [["--web"]]
        elif choice == 7:
            runs = [["--admin"] + plant_flag]
        elif choice == 8:
            realistic_plant = not realistic_plant
            continue
        for argv in runs:
            print(f"\n> python \"FAULT OR ATTACK.py\" {' '.join(argv)}")
            try:
                main(argv)
            except SystemExit as stop:          # argparse errors: show them, stay in the menu
                if stop.code not in (0, None):
                    print("(That option could not run; see the message above.)")
        input("\nPress Enter to return to the menu...")
