"""Modbus TCP, the small part of it this project needs, written with the standard library only.

A Modbus TCP message is a 7-byte header (the MBAP header) followed by the PDU:

    transaction id (2 bytes)  the client's number for this request; the reply repeats it
    protocol id    (2 bytes)  always 0 for Modbus
    length         (2 bytes)  how many bytes follow: the unit id plus the PDU
    unit id        (1 byte)   which device behind a gateway (we ignore it, like most TCP devices)
    PDU                       function code (1 byte) + data

Function codes supported (the ones every PLC has):
    1 read coils               (bits you can write, e.g. "force pump ON")
    2 read discrete inputs     (bits you can only read, e.g. "high-level switch")
    3 read holding registers   (16-bit numbers you can write, e.g. a setpoint)
    4 read input registers     (16-bit numbers you can only read, e.g. the level reading)
    5 write single coil        6 write single register
    15 write multiple coils    16 write multiple registers

Note what is missing: there is no login, no password and no encryption. Any machine that can reach the
port can read and write. That is the whole security problem with Modbus, and why this project watches WHO writes.
"""

from __future__ import annotations

import socket
import socketserver
import struct
import threading

READ_COILS, READ_DISCRETE, READ_HOLDING, READ_INPUT = 1, 2, 3, 4
WRITE_COIL, WRITE_REGISTER, WRITE_COILS, WRITE_REGISTERS = 5, 6, 15, 16
WRITES = {WRITE_COIL, WRITE_REGISTER, WRITE_COILS, WRITE_REGISTERS}
NAMES = {READ_COILS: "read coils", READ_DISCRETE: "read discrete inputs", READ_HOLDING: "read holding registers",
         READ_INPUT: "read input registers", WRITE_COIL: "write coil", WRITE_REGISTER: "write register",
         WRITE_COILS: "write coils", WRITE_REGISTERS: "write registers"}

# Exception codes a device sends back instead of an answer.
ILLEGAL_FUNCTION, ILLEGAL_ADDRESS, ILLEGAL_VALUE = 1, 2, 3

NO_READING = 0xFFFF   # register value meaning "no reading" (sensor silent or not fitted)


class ModbusError(Exception):
    """The device refused the request. code is the Modbus exception code."""

    def __init__(self, code: int, message: str = ""):
        super().__init__(message or f"Modbus exception {code}")
        self.code = code


class Device:
    """What a Modbus device must answer. Subclasses override the tables they have; the rest refuse."""

    def read_bits(self, table: int, start: int, count: int) -> list[bool]:
        raise ModbusError(ILLEGAL_ADDRESS)

    def read_registers(self, table: int, start: int, count: int) -> list[int]:
        raise ModbusError(ILLEGAL_ADDRESS)

    def write_bits(self, start: int, values: list[bool], peer: str) -> None:
        raise ModbusError(ILLEGAL_ADDRESS)

    def write_registers(self, start: int, values: list[int], peer: str) -> None:
        raise ModbusError(ILLEGAL_ADDRESS)

    # Hooks for the watchers: called for every connection and every request, whatever the outcome.
    def on_connect(self, peer: str) -> None:
        pass

    def on_request(self, peer: str, function: int, start: int, values: list | None) -> None:
        pass


def _pack_bits(bits: list[bool]) -> bytes:
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)       # Modbus packs bits lowest-first
    return bytes(out)


def _unpack_bits(data: bytes, count: int) -> list[bool]:
    return [bool(data[i // 8] >> (i % 8) & 1) for i in range(count)]


def process(device: Device, pdu: bytes, peer: str) -> bytes:
    """Answer one request PDU. Returns the reply PDU (an exception reply if the device refused)."""
    if not pdu:
        return bytes([0x80, ILLEGAL_FUNCTION])
    fc = pdu[0]
    try:
        if fc in (READ_COILS, READ_DISCRETE, READ_HOLDING, READ_INPUT):
            if len(pdu) != 5:
                raise ModbusError(ILLEGAL_VALUE)
            start, count = struct.unpack(">HH", pdu[1:5])
            device.on_request(peer, fc, start, None)
            if fc in (READ_COILS, READ_DISCRETE):
                if not 1 <= count <= 2000:
                    raise ModbusError(ILLEGAL_VALUE)
                data = _pack_bits(device.read_bits(fc, start, count))
            else:
                if not 1 <= count <= 125:
                    raise ModbusError(ILLEGAL_VALUE)
                data = struct.pack(f">{count}H", *device.read_registers(fc, start, count))
            return bytes([fc, len(data)]) + data
        if fc == WRITE_COIL:
            start, raw = struct.unpack(">HH", pdu[1:5])
            if raw not in (0x0000, 0xFF00):
                raise ModbusError(ILLEGAL_VALUE)
            device.on_request(peer, fc, start, [raw == 0xFF00])
            device.write_bits(start, [raw == 0xFF00], peer)
            return pdu[:5]
        if fc == WRITE_REGISTER:
            start, value = struct.unpack(">HH", pdu[1:5])
            device.on_request(peer, fc, start, [value])
            device.write_registers(start, [value], peer)
            return pdu[:5]
        if fc in (WRITE_COILS, WRITE_REGISTERS):
            start, count, nbytes = struct.unpack(">HHB", pdu[1:6])
            body = pdu[6:6 + nbytes]
            if len(body) != nbytes or count < 1:
                raise ModbusError(ILLEGAL_VALUE)
            if fc == WRITE_COILS:
                if nbytes != (count + 7) // 8:
                    raise ModbusError(ILLEGAL_VALUE)
                values = _unpack_bits(body, count)
                device.on_request(peer, fc, start, values)
                device.write_bits(start, values, peer)
            else:
                if nbytes != 2 * count:
                    raise ModbusError(ILLEGAL_VALUE)
                values = list(struct.unpack(f">{count}H", body))
                device.on_request(peer, fc, start, values)
                device.write_registers(start, values, peer)
            return struct.pack(">BHH", fc, start, count)
        device.on_request(peer, fc, 0, None)
        raise ModbusError(ILLEGAL_FUNCTION)
    except ModbusError as e:
        return bytes([fc | 0x80, e.code])
    except struct.error:
        return bytes([fc | 0x80, ILLEGAL_VALUE])


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        device: Device = self.server.device          # type: ignore[attr-defined]
        peer = self.client_address[0]
        device.on_connect(peer)
        sock = self.request
        while True:
            header = _recv_exact(sock, 7)
            if header is None:
                return
            tid, proto, length, unit = struct.unpack(">HHHB", header)
            if proto != 0 or not 2 <= length <= 254:
                return                                   # not Modbus: hang up, like a real device would
            pdu = _recv_exact(sock, length - 1)
            if pdu is None:
                return
            reply = process(device, pdu, peer)
            sock.sendall(struct.pack(">HHHB", tid, 0, len(reply) + 1, unit) + reply)


class Server(socketserver.ThreadingTCPServer):
    """A Modbus TCP server for one device, answering in background threads."""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, device: Device, host: str = "127.0.0.1", port: int = 5020):
        self.device = device
        super().__init__((host, port), _Handler)
        self.thread = threading.Thread(target=self.serve_forever, name=f"modbus-{port}", daemon=True)

    @property
    def address(self) -> str:
        host, port = self.server_address[:2]
        return f"{host}:{port}"

    def start(self) -> "Server":
        self.thread.start()
        return self

    def close(self) -> None:
        self.shutdown()
        self.server_close()


class Client:
    """A minimal Modbus TCP client. source_ip picks which of this computer's addresses the request comes from,
    so on one laptop the lab attacker can appear as a different machine (e.g. 127.0.0.66)."""

    def __init__(self, host: str, port: int, source_ip: str | None = None, timeout: float = 3.0, unit: int = 1):
        self.sock = socket.create_connection((host, port), timeout=timeout,
                                             source_address=(source_ip, 0) if source_ip else None)
        self.unit = unit
        self.tid = 0

    def close(self) -> None:
        self.sock.close()

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def request(self, pdu: bytes) -> bytes:
        self.tid = (self.tid + 1) & 0xFFFF
        self.sock.sendall(struct.pack(">HHHB", self.tid, 0, len(pdu) + 1, self.unit) + pdu)
        header = _recv_exact(self.sock, 7)
        if header is None:
            raise ConnectionError("the device closed the connection")
        tid, _, length, _ = struct.unpack(">HHHB", header)
        reply = _recv_exact(self.sock, length - 1)
        if reply is None or tid != self.tid:
            raise ConnectionError("bad reply")
        if reply[0] & 0x80:
            raise ModbusError(reply[1], f"device refused {NAMES.get(pdu[0], pdu[0])}: exception {reply[1]}")
        return reply

    def _read(self, fc: int, start: int, count: int) -> bytes:
        return self.request(struct.pack(">BHH", fc, start, count))[2:]

    def read_coils(self, start: int, count: int = 1) -> list[bool]:
        return _unpack_bits(self._read(READ_COILS, start, count), count)

    def read_discrete(self, start: int, count: int = 1) -> list[bool]:
        return _unpack_bits(self._read(READ_DISCRETE, start, count), count)

    def read_holding(self, start: int, count: int = 1) -> list[int]:
        return list(struct.unpack(f">{count}H", self._read(READ_HOLDING, start, count)))

    def read_input(self, start: int, count: int = 1) -> list[int]:
        return list(struct.unpack(f">{count}H", self._read(READ_INPUT, start, count)))

    def write_coil(self, address: int, on: bool) -> None:
        self.request(struct.pack(">BHH", WRITE_COIL, address, 0xFF00 if on else 0))

    def write_register(self, address: int, value: int) -> None:
        self.request(struct.pack(">BHH", WRITE_REGISTER, address, value))
