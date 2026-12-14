"""Start one local, offline equipment review. Used by the Windows kit and the source launcher."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from fault_or_attack.admin.server import serve
from fault_or_attack.admin.site import load_site
from fault_or_attack.config import PROJECT_DIR


def main(argv=None):
    parser = argparse.ArgumentParser(description="Open the Fault or Attack offline review console.")
    parser.add_argument("--site", type=Path, default=PROJECT_DIR / "data" / "demo-site" / "site.json",
                        help="Use this site file instead of the simulated North Quay recordings")
    parser.add_argument("--port", type=int, default=0, help="Local port. A free port is selected by default.")
    parser.add_argument("--no-browser", action="store_true", help="Print the local link without opening a browser")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("Use a port from 0 to 65535.")
    print("Fault or Attack | Local review")
    print("Keep this window open while you work. Save progress before closing it.")
    try:
        site = load_site(args.site)
        serve(site, host="127.0.0.1", port=args.port, open_browser=not args.no_browser)
    except (OSError, ValueError, OverflowError) as exc:
        print(f"Unable to start the review. {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
