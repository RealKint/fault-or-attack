"""OPC UA: how the detector would read a real plant's DCS (Distributed Control System).

    python "FAULT OR ATTACK.py" --dcs                       a simulated DCS: the tank published as OPC UA tags
    python "FAULT OR ATTACK.py" --admin --opcua             the console reads those tags, read-only (second terminal)
    python "FAULT OR ATTACK.py" --opcua-attack pump-on      lab attack: write to the DCS like an intruder (third terminal)

On a real terminal the detector would not sit on the tank's wires. It would read the tank's tags from the site's DCS,
read-only, over OPC UA: the standard way to read live data from a DCS. Pointing --opcua at a real DCS only needs its
address and a tag map (--opcua-tags) from our names to the site's tag names.

Modules:
    tags.py      the tag names the simulated DCS publishes, and the tag map the reader uses
    dcs.py       SimDcs: the simulated DCS (an OPC UA server with the tank simulator inside)
    reader.py    OpcUaSource: the console's read-only OPC UA data source
    attacker.py  lab attacks: browse the tags with no login, force the pump, change the setpoint

This part needs the optional asyncua library (python -m pip install asyncua). The simulator, the detector and the rest
of the project still use only the standard library.
"""

from __future__ import annotations

DEFAULT_PORT = 4840                 # the usual OPC UA port
DEFAULT_PATH = "/fault-or-attack/"


def default_url(host: str = "127.0.0.1", port: int = DEFAULT_PORT) -> str:
    return f"opc.tcp://{host}:{port}{DEFAULT_PATH}"


def require() -> None:
    """Fail with a plain message when the optional OPC UA library is missing."""
    try:
        import asyncua  # noqa: F401
    except ImportError as e:
        raise RuntimeError("OPC UA needs the asyncua library. Install it once with:  python -m pip install asyncua") \
            from e
    # asyncua warns about the lab's no-security setup on every start, and logs every refused request as an error;
    # the DCS's own event log already says both, more plainly.
    import logging
    logging.getLogger("asyncua").setLevel(logging.CRITICAL)
