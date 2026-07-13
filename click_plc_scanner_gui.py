#!/usr/bin/env python3
"""
click_plc_scanner_gui.py - Standalone web GUI for scanning AutomationDirect
CLICK PLCs over Modbus TCP and EtherNet/IP (ENIP/CIP).

This is a self-contained application. The protocol engine (Modbus TCP and
EtherNet/IP CIP) is implemented natively using only the Python standard
library sockets -- it does NOT shell out to nmap, msfconsole, pymodbus, or
pycomm3. The only third-party dependency is Flask, used to serve the browser
GUI.

Protocol coverage:
  EtherNet/IP (TCP/UDP 44818)
    - List Identity (encapsulation command 0x63)
    - CIP Get_Attribute_Single (0x0E) via RegisterSession + SendRRData
        * TCP/IP Interface Object (class 0xF5): IP config, hostname
        * Ethernet Link Object (class 0xF6): speed, flags, MAC
        * Assembly Object (class 0x04): input/output assemblies
  Modbus TCP (502)
    - FC01 read coils, FC02 read discrete inputs,
      FC03 read holding registers, FC04 read input registers
    - CLICK device info from SD registers (firmware, IP, subnet, gateway,
      MAC, EtherNet/IP status)
    - CLICK address-type range scanning (X, Y, C, DS, DD, DF, ...)

Data maps and byte offsets are derived from the public reference tooling in
cutaway-security/click-plc-scanner (GPL-3.0, Don C. Weber) and the CLICK PLC
user documentation.

USE ONLY WITH AUTHORIZATION. Scanning industrial control systems can disrupt
operations. Confirm the target is in scope before running.

Usage:
    pip install flask
    python3 click_plc_scanner_gui.py                 # serve on 127.0.0.1:5000
    python3 click_plc_scanner_gui.py --host 0.0.0.0 --port 8080
    python3 click_plc_scanner_gui.py --selftest      # offline parser tests
"""

import argparse
import re
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

APP_VERSION = "1.0.0"

# =============================================================================
# Section: Reference data (CLICK PLC + CIP)
# =============================================================================

# ENIP encapsulation commands
ENIP_LIST_IDENTITY = 0x63
ENIP_LIST_SERVICES = 0x04
ENIP_REGISTER_SESSION = 0x65
ENIP_SEND_RR_DATA = 0x6F

# CIP service codes
CIP_GET_ATTRIBUTE_SINGLE = 0x0E

# CIP object classes
CLASS_IDENTITY = 0x01
CLASS_ASSEMBLY = 0x04
CLASS_TCPIP = 0xF5
CLASS_ETHERNET_LINK = 0xF6

# Assembly instances (CLICK connection mapping)
ASSEMBLY_INSTANCES = {
    1: {"input": 101, "output": 102},
    2: {"input": 103, "output": 104},
}

# Vendor IDs (merged from the reference tooling)
VENDOR_NAMES = {
    0: "Reserved",
    1: "Rockwell Automation / Allen-Bradley",
    47: "Omron",
    82: "Mitsubishi Electric",
    145: "Siemens",
    482: "Koyo Electronics (AutomationDirect)",
    646: "Schneider Electric",
    862: "Siemens",
    898: "AutomationDirect",
}

DEVICE_TYPE_NAMES = {
    0: "Generic Device",
    2: "AC Drive",
    7: "General Purpose Discrete I/O",
    12: "Communications Adapter",
    14: "Programmable Logic Controller",
    24: "Human-Machine Interface",
    43: "Generic Device (keyable)",
}

CIP_GENERAL_STATUS = {
    0x00: "Success",
    0x01: "Connection Failure",
    0x04: "Path Segment Error",
    0x05: "Path Destination Unknown (class/instance/attr not supported)",
    0x08: "Service Not Supported",
    0x09: "Invalid Attribute Value",
    0x0E: "Attribute Not Settable",
    0x0F: "Privilege Violation",
    0x13: "Not Enough Data",
    0x14: "Attribute Not Supported",
    0x15: "Too Much Data",
    0x16: "Object Does Not Exist",
    0x20: "Invalid Parameter",
    0x26: "Path Size Invalid",
}

# Modbus function codes
FC_READ_COILS = 1
FC_READ_DISCRETE_INPUTS = 2
FC_READ_HOLDING_REGISTERS = 3
FC_READ_INPUT_REGISTERS = 4

MODBUS_EXCEPTIONS = {
    1: "Illegal Function",
    2: "Illegal Data Address",
    3: "Illegal Data Value",
    4: "Slave Device Failure",
    5: "Acknowledge",
    6: "Slave Device Busy",
    8: "Memory Parity Error",
    10: "Gateway Path Unavailable",
    11: "Gateway Target Device Failed to Respond",
}

# Data format identifiers
FMT_BOOL = "bool"
FMT_INT16 = "int16"
FMT_INT32 = "int32"
FMT_FLOAT = "float"
FMT_HEX = "hex"

RATE_PRESETS = {"normal": 0.05, "moderate": 0.20, "slow": 0.50}


@dataclass
class AddressType:
    name: str
    description: str
    start_address: int
    count: int
    function_code: int
    word_size: int
    data_format: str


# CLICK PLC address type map (Modbus start addresses are 0-based hex).
CLICK_ADDRESS_TYPES: Dict[str, AddressType] = {
    "X0": AddressType("X0", "CPU Input Points", 0x0000, 36, FC_READ_DISCRETE_INPUTS, 1, FMT_BOOL),
    "X1": AddressType("X1", "Module 1 Input Points", 0x0020, 16, FC_READ_DISCRETE_INPUTS, 1, FMT_BOOL),
    "X2": AddressType("X2", "Module 2 Input Points", 0x0040, 16, FC_READ_DISCRETE_INPUTS, 1, FMT_BOOL),
    "X3": AddressType("X3", "Module 3 Input Points", 0x0060, 16, FC_READ_DISCRETE_INPUTS, 1, FMT_BOOL),
    "X4": AddressType("X4", "Module 4 Input Points", 0x0080, 16, FC_READ_DISCRETE_INPUTS, 1, FMT_BOOL),
    "X5": AddressType("X5", "Module 5 Input Points", 0x00A0, 16, FC_READ_DISCRETE_INPUTS, 1, FMT_BOOL),
    "X6": AddressType("X6", "Module 6 Input Points", 0x00C0, 16, FC_READ_DISCRETE_INPUTS, 1, FMT_BOOL),
    "X7": AddressType("X7", "Module 7 Input Points", 0x00E0, 16, FC_READ_DISCRETE_INPUTS, 1, FMT_BOOL),
    "X8": AddressType("X8", "Module 8 Input Points", 0x0100, 16, FC_READ_DISCRETE_INPUTS, 1, FMT_BOOL),
    "Y0": AddressType("Y0", "CPU Output Points", 0x2000, 36, FC_READ_COILS, 1, FMT_BOOL),
    "Y1": AddressType("Y1", "Module 1 Output Points", 0x2020, 16, FC_READ_COILS, 1, FMT_BOOL),
    "Y2": AddressType("Y2", "Module 2 Output Points", 0x2040, 16, FC_READ_COILS, 1, FMT_BOOL),
    "Y3": AddressType("Y3", "Module 3 Output Points", 0x2060, 16, FC_READ_COILS, 1, FMT_BOOL),
    "Y4": AddressType("Y4", "Module 4 Output Points", 0x2080, 16, FC_READ_COILS, 1, FMT_BOOL),
    "Y5": AddressType("Y5", "Module 5 Output Points", 0x20A0, 16, FC_READ_COILS, 1, FMT_BOOL),
    "Y6": AddressType("Y6", "Module 6 Output Points", 0x20C0, 16, FC_READ_COILS, 1, FMT_BOOL),
    "Y7": AddressType("Y7", "Module 7 Output Points", 0x20E0, 16, FC_READ_COILS, 1, FMT_BOOL),
    "Y8": AddressType("Y8", "Module 8 Output Points", 0x2100, 16, FC_READ_COILS, 1, FMT_BOOL),
    "C": AddressType("C", "Control Relays", 0x4000, 2000, FC_READ_COILS, 1, FMT_BOOL),
    "T": AddressType("T", "Timer Status", 0xB000, 500, FC_READ_COILS, 1, FMT_BOOL),
    "CT": AddressType("CT", "Counter Status", 0xC000, 250, FC_READ_COILS, 1, FMT_BOOL),
    "SC": AddressType("SC", "System Control Relays", 0xF000, 1000, FC_READ_COILS, 1, FMT_BOOL),
    "DS": AddressType("DS", "Data Register (INT16)", 0x0000, 4500, FC_READ_HOLDING_REGISTERS, 1, FMT_INT16),
    "DD": AddressType("DD", "Data Register (INT32)", 0x4000, 1000, FC_READ_HOLDING_REGISTERS, 2, FMT_INT32),
    "DH": AddressType("DH", "Data Register (HEX)", 0x6000, 500, FC_READ_HOLDING_REGISTERS, 2, FMT_HEX),
    "DF": AddressType("DF", "Data Register (FLOAT)", 0x7000, 500, FC_READ_HOLDING_REGISTERS, 2, FMT_FLOAT),
    "TD": AddressType("TD", "Timer Data", 0xB000, 500, FC_READ_HOLDING_REGISTERS, 1, FMT_INT16),
    "CTD": AddressType("CTD", "Counter Data", 0xC000, 250, FC_READ_HOLDING_REGISTERS, 2, FMT_INT32),
    "SD": AddressType("SD", "System Data Register", 0xF000, 1000, FC_READ_HOLDING_REGISTERS, 1, FMT_INT16),
    "XD": AddressType("XD", "Input Register", 0xE000, 9, FC_READ_INPUT_REGISTERS, 2, FMT_INT32),
    "YD": AddressType("YD", "Output Register", 0xE200, 9, FC_READ_HOLDING_REGISTERS, 2, FMT_INT32),
    "TXT": AddressType("TXT", "Text Data", 0x9000, 1000, FC_READ_HOLDING_REGISTERS, 2, FMT_HEX),
}
COMMON_TYPES = ["X0", "Y0", "C", "DS", "DD", "DF"]
ALL_TYPE_NAMES = list(CLICK_ADDRESS_TYPES.keys())

# CLICK SD-register layout for device info (0-based Modbus addresses, FC03).
SD_BASE = 0xF000
SD_FIRMWARE = SD_BASE + 4       # SD5 (minor), SD6 (major)
SD_IP = SD_BASE + 79            # SD80-83
SD_SUBNET = SD_BASE + 83        # SD84-87
SD_GATEWAY = SD_BASE + 87       # SD88-91
SD_EIP_STATUS = SD_BASE + 100   # SD101-102
SD_MAC = SD_BASE + 187          # SD188-193

# I/O bases for the quick Modbus snapshot
X_BASE = 0x0000
Y_BASE = 0x2000
DS_BASE = 0x0000
DD_BASE = 0x4000


# =============================================================================
# Section: Validation helpers
# =============================================================================

_HOST_RE = re.compile(r"^[A-Za-z0-9.\-]{1,255}$")


def validate_host(host: str) -> str:
    host = (host or "").strip()
    if not host or not _HOST_RE.match(host):
        raise ValueError("Invalid host. Use an IPv4 address or hostname (letters, digits, dot, hyphen).")
    return host


def validate_port(port: Any, default: int) -> int:
    try:
        p = int(port)
    except (TypeError, ValueError):
        return default
    if not (1 <= p <= 65535):
        raise ValueError(f"Port out of range: {p}")
    return p


def clamp(value: Any, low: int, high: int, default: int) -> int:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, v))


# =============================================================================
# Section: Socket helpers
# =============================================================================

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Receive exactly n bytes (raises on short read / closed socket)."""
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    if len(data) < n:
        raise ConnectionError(f"Short read: expected {n} bytes, got {len(data)}")
    return data


# =============================================================================
# Section: EtherNet/IP engine
# =============================================================================

def _enip_header(command: int, data: bytes = b"", session: int = 0, status: int = 0) -> bytes:
    return struct.pack("<HHII8sI", command, len(data), session, status, b"\x00" * 8, 0) + data


def enip_list_identity(host: str, port: int, timeout: float, use_udp: bool = False) -> Dict[str, Any]:
    """Send a List Identity request and parse the CIP identity item."""
    packet = _enip_header(ENIP_LIST_IDENTITY)
    if use_udp:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(packet, (host, port))
            resp, _ = s.recvfrom(4096)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            s.sendall(packet)
            header = _recv_exact(s, 24)
            length = struct.unpack("<H", header[2:4])[0]
            body = _recv_exact(s, length) if length else b""
            resp = header + body
    return _parse_list_identity(resp)


def _parse_list_identity(resp: bytes) -> Dict[str, Any]:
    if len(resp) < 28:
        raise ValueError(f"ENIP response too short ({len(resp)} bytes)")
    command = struct.unpack("<H", resp[0:2])[0]
    if command != ENIP_LIST_IDENTITY:
        raise ValueError(f"Unexpected ENIP command 0x{command:02x}")
    # Item type ID is at absolute offset 26 (0-based); CIP identity == 0x0C
    type_id = struct.unpack("<H", resp[26:28])[0]
    if type_id != 0x0C:
        raise ValueError(f"Unexpected CPF item type 0x{type_id:04x}")
    if len(resp) < 63:
        raise ValueError(f"ENIP identity incomplete ({len(resp)} bytes)")

    device_ip = ".".join(str(b) for b in resp[36:40])           # big-endian sockaddr
    vendor_id = struct.unpack("<H", resp[48:50])[0]
    device_type = struct.unpack("<H", resp[50:52])[0]
    product_code = struct.unpack("<H", resp[52:54])[0]
    rev_major, rev_minor = resp[54], resp[55]
    status = struct.unpack("<H", resp[56:58])[0]
    serial = struct.unpack("<I", resp[58:62])[0]
    name_len = resp[62]
    product_name = resp[63:63 + name_len].decode("ascii", errors="replace")
    state_idx = 63 + name_len
    state = resp[state_idx] if state_idx < len(resp) else 0

    return {
        "vendor_id": vendor_id,
        "vendor_name": VENDOR_NAMES.get(vendor_id, f"Unknown ({vendor_id})"),
        "device_type": device_type,
        "device_type_name": DEVICE_TYPE_NAMES.get(device_type, f"Unknown ({device_type})"),
        "product_code": product_code,
        "revision": f"{rev_major}.{rev_minor}",
        "status": f"0x{status:04X}",
        "serial_number": f"0x{serial:08X}",
        "product_name": product_name,
        "state": f"0x{state:02X}",
        "device_ip": device_ip,
    }


class EnipCipClient:
    """Minimal CIP explicit-messaging client (RegisterSession + SendRRData)."""

    def __init__(self, host: str, port: int, timeout: float):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock: Optional[socket.socket] = None
        self.session = 0

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect((self.host, self.port))
        # RegisterSession: protocol version 1, options 0
        self.sock.sendall(_enip_header(ENIP_REGISTER_SESSION, struct.pack("<HH", 1, 0)))
        header = _recv_exact(self.sock, 24)
        length = struct.unpack("<H", header[2:4])[0]
        if length:
            _recv_exact(self.sock, length)
        self.session = struct.unpack("<I", header[4:8])[0]
        if self.session == 0:
            raise ConnectionError("Device did not return an ENIP session handle")

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    @staticmethod
    def _logical_segment(seg_type: int, value: int) -> bytes:
        # 8-bit logical segment when value fits in a byte, else 16-bit.
        if value <= 0xFF:
            return struct.pack("<BB", seg_type, value)
        return struct.pack("<BBH", seg_type | 0x01, 0x00, value)

    def get_attribute_single(self, class_code: int, instance: int, attribute: int
                             ) -> Tuple[int, bytes]:
        """Return (general_status, attribute_data)."""
        path = (self._logical_segment(0x20, class_code)
                + self._logical_segment(0x24, instance)
                + self._logical_segment(0x30, attribute))
        if len(path) % 2:
            path += b"\x00"
        mr = struct.pack("<BB", CIP_GET_ATTRIBUTE_SINGLE, len(path) // 2) + path

        # CPF: null address item + unconnected data item
        cpf = struct.pack("<HH", 0x0000, 0x0000)              # null address item
        cpf += struct.pack("<HH", 0x00B2, len(mr)) + mr        # unconnected data item
        data = struct.pack("<IH", 0, 5) + struct.pack("<H", 2) + cpf  # iface handle, timeout, item count

        self.sock.sendall(_enip_header(ENIP_SEND_RR_DATA, data, session=self.session))
        header = _recv_exact(self.sock, 24)
        length = struct.unpack("<H", header[2:4])[0]
        body = _recv_exact(self.sock, length) if length else b""
        return self._parse_rr_reply(body)

    @staticmethod
    def _parse_rr_reply(body: bytes) -> Tuple[int, bytes]:
        # body: iface handle(4) timeout(2) item_count(2) then CPF items
        off = 8
        item_count = struct.unpack("<H", body[6:8])[0]
        reply = b""
        for _ in range(item_count):
            type_id, item_len = struct.unpack("<HH", body[off:off + 4])
            off += 4
            item = body[off:off + item_len]
            off += item_len
            if type_id == 0x00B2:
                reply = item
        if len(reply) < 4:
            raise ValueError("Empty CIP reply")
        # reply: service(1) reserved(1) gen_status(1) add_status_size(1) [add_status] data
        gen_status = reply[2]
        add_size = reply[3]
        attr_data = reply[4 + add_size * 2:]
        return gen_status, attr_data


def enip_get_network_info(host: str, port: int, timeout: float) -> Dict[str, Any]:
    """Read TCP/IP Interface + Ethernet Link objects via CIP."""
    info: Dict[str, Any] = {}
    errors: List[str] = []
    with EnipCipClient(host, port, timeout) as c:
        # TCP/IP Interface Object attr 5: interface configuration
        st, raw = c.get_attribute_single(CLASS_TCPIP, 1, 5)
        if st == 0 and len(raw) >= 12:
            info["ip_address"] = ".".join(str(b) for b in reversed(raw[0:4]))
            info["subnet_mask"] = ".".join(str(b) for b in reversed(raw[4:8]))
            info["gateway"] = ".".join(str(b) for b in reversed(raw[8:12]))
        elif st != 0:
            errors.append(f"TCP/IP config: {CIP_GENERAL_STATUS.get(st, hex(st))}")

        # attr 6: host name (2-byte length prefix)
        st, raw = c.get_attribute_single(CLASS_TCPIP, 1, 6)
        if st == 0 and len(raw) >= 2:
            slen = struct.unpack("<H", raw[:2])[0]
            info["hostname"] = raw[2:2 + slen].decode("ascii", errors="replace")

        # Ethernet Link Object attr 1: speed, attr 2: flags, attr 3: MAC
        st, raw = c.get_attribute_single(CLASS_ETHERNET_LINK, 1, 1)
        if st == 0 and len(raw) >= 4:
            info["link_speed_mbps"] = struct.unpack("<I", raw[:4])[0]
        st, raw = c.get_attribute_single(CLASS_ETHERNET_LINK, 1, 2)
        if st == 0 and len(raw) >= 4:
            info["link_flags"] = f"0x{struct.unpack('<I', raw[:4])[0]:08X}"
        st, raw = c.get_attribute_single(CLASS_ETHERNET_LINK, 1, 3)
        if st == 0 and len(raw) >= 6:
            info["mac_address"] = ":".join(f"{b:02X}" for b in raw[:6])
        elif st != 0:
            errors.append(f"MAC: {CIP_GENERAL_STATUS.get(st, hex(st))}")
    if errors:
        info["_warnings"] = errors
    return info


def enip_get_assembly(host: str, port: int, timeout: float, connection: int) -> Dict[str, Any]:
    if connection not in ASSEMBLY_INSTANCES:
        raise ValueError("connection must be 1 or 2")
    instance = ASSEMBLY_INSTANCES[connection]["input"]
    with EnipCipClient(host, port, timeout) as c:
        st, raw = c.get_attribute_single(CLASS_ASSEMBLY, instance, 3)
    if st != 0:
        return {"connection": connection, "instance": instance, "size": 0,
                "error": CIP_GENERAL_STATUS.get(st, f"status 0x{st:02X}")}
    int16 = [struct.unpack("<h", raw[i:i + 2])[0] for i in range(0, len(raw) - 1, 2)]
    int32 = [struct.unpack("<i", raw[i:i + 4])[0] for i in range(0, len(raw) - 3, 4)]
    floats = [round(struct.unpack("<f", raw[i:i + 4])[0], 5) for i in range(0, len(raw) - 3, 4)]
    return {
        "connection": connection,
        "instance": instance,
        "size": len(raw),
        "hex": raw.hex(),
        "int16": int16,
        "int32": int32,
        "float": floats,
    }


# =============================================================================
# Section: Modbus TCP engine
# =============================================================================

class ModbusClient:
    def __init__(self, host: str, port: int, timeout: float, unit_id: int = 0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.unit_id = unit_id
        self.sock: Optional[socket.socket] = None
        self._tid = 0

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect((self.host, self.port))

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _request(self, fc: int, address: int, count: int) -> bytes:
        self._tid = (self._tid + 1) % 0x10000
        pdu = struct.pack(">BHH", fc, address, count)
        mbap = struct.pack(">HHHB", self._tid, 0, len(pdu) + 1, self.unit_id)
        self.sock.sendall(mbap + pdu)

        head = _recv_exact(self.sock, 7)   # transaction, proto, length, unit
        length = struct.unpack(">H", head[4:6])[0]
        rest = _recv_exact(self.sock, length - 1)  # length includes unit id already consumed
        resp_fc = rest[0]
        if resp_fc == (fc | 0x80):
            code = rest[1]
            raise IOError(f"Modbus exception {code}: {MODBUS_EXCEPTIONS.get(code, 'Unknown')}")
        if resp_fc != fc:
            raise IOError(f"Unexpected function code {resp_fc}")
        byte_count = rest[1]
        return rest[2:2 + byte_count]

    @staticmethod
    def _bits(data: bytes, count: int) -> List[bool]:
        out = []
        for i in range(count):
            byte_idx = i // 8
            bit_idx = i % 8
            if byte_idx < len(data):
                out.append(bool((data[byte_idx] >> bit_idx) & 1))
        return out

    def read_coils(self, address: int, count: int) -> List[bool]:
        return self._bits(self._request(FC_READ_COILS, address, count), count)

    def read_discrete_inputs(self, address: int, count: int) -> List[bool]:
        return self._bits(self._request(FC_READ_DISCRETE_INPUTS, address, count), count)

    def read_holding_registers(self, address: int, count: int) -> List[int]:
        data = self._request(FC_READ_HOLDING_REGISTERS, address, count)
        return [struct.unpack(">H", data[i:i + 2])[0] for i in range(0, len(data), 2)]

    def read_input_registers(self, address: int, count: int) -> List[int]:
        data = self._request(FC_READ_INPUT_REGISTERS, address, count)
        return [struct.unpack(">H", data[i:i + 2])[0] for i in range(0, len(data), 2)]


# ---- Conversions (CLICK little-endian word order: low word first) -----------

def to_int16(reg: int) -> int:
    return reg - 0x10000 if reg >= 0x8000 else reg


def to_int32(regs: List[int]) -> int:
    if len(regs) < 2:
        return regs[0] if regs else 0
    val = (regs[1] << 16) | regs[0]
    return val - 0x100000000 if val >= 0x80000000 else val


def to_float(regs: List[int]) -> float:
    if len(regs) < 2:
        return 0.0
    return round(struct.unpack(">f", struct.pack(">HH", regs[1], regs[0]))[0], 5)


def to_hex(regs: List[int]) -> str:
    if len(regs) == 1:
        return f"0x{regs[0]:04X}"
    return f"0x{regs[1]:04X}{regs[0]:04X}"


def convert(regs: List[int], fmt: str) -> Any:
    if fmt == FMT_INT16:
        return to_int16(regs[0])
    if fmt == FMT_INT32:
        return to_int32(regs)
    if fmt == FMT_FLOAT:
        return to_float(regs)
    if fmt == FMT_HEX:
        return to_hex(regs)
    return regs[0]


def modbus_device_info(host: str, port: int, timeout: float, unit_id: int) -> Dict[str, Any]:
    """CLICK device info via SD registers (firmware, IP, subnet, gw, MAC, EIP)."""
    info: Dict[str, Any] = {}
    with ModbusClient(host, port, timeout, unit_id) as c:
        try:
            fw = c.read_holding_registers(SD_FIRMWARE, 2)  # SD5 minor, SD6 major
            info["firmware"] = f"{fw[1]}.{fw[0]:02d}"
        except (IOError, OSError):
            pass
        for key, base in (("ip_address", SD_IP), ("subnet_mask", SD_SUBNET), ("gateway", SD_GATEWAY)):
            try:
                regs = c.read_holding_registers(base, 4)
                info[key] = ".".join(str(r & 0xFF) for r in regs[:4])
            except (IOError, OSError):
                pass
        try:
            mac = c.read_holding_registers(SD_MAC, 6)
            info["mac_address"] = ":".join(f"{(r & 0xFF):02X}" for r in mac[:6])
        except (IOError, OSError):
            pass
        try:
            eip = c.read_holding_registers(SD_EIP_STATUS, 2)
            status = eip[0]
            info["eip_enabled"] = f"{'Yes' if status else 'No'} (Status: 0x{status:04X})"
        except (IOError, OSError):
            pass
    if not info:
        raise IOError("No device information returned (check Unit ID and that Modbus is enabled)")
    return info


def modbus_io_snapshot(host: str, port: int, timeout: float, unit_id: int,
                       coil_count: int, reg_count: int) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    with ModbusClient(host, port, timeout, unit_id) as c:
        try:
            out["x_inputs"] = [1 if b else 0 for b in c.read_discrete_inputs(X_BASE, coil_count)]
        except (IOError, OSError) as e:
            out["x_inputs_error"] = str(e)
        try:
            out["y_outputs"] = [1 if b else 0 for b in c.read_coils(Y_BASE, coil_count)]
        except (IOError, OSError) as e:
            out["y_outputs_error"] = str(e)
        try:
            out["ds_registers"] = [to_int16(r) for r in c.read_holding_registers(DS_BASE, reg_count)]
        except (IOError, OSError) as e:
            out["ds_registers_error"] = str(e)
        try:
            dd = c.read_holding_registers(DD_BASE, reg_count * 2)
            out["dd_registers"] = [to_int32(dd[i:i + 2]) for i in range(0, len(dd), 2)]
        except (IOError, OSError) as e:
            out["dd_registers_error"] = str(e)
    return out


def modbus_scan_types(host: str, port: int, timeout: float, unit_id: int,
                      types: List[str], limit: int, rate: float) -> Dict[str, List[Dict[str, Any]]]:
    """Scan CLICK address-type ranges. limit=0 means the type's full range."""
    results: Dict[str, List[Dict[str, Any]]] = {}
    with ModbusClient(host, port, timeout, unit_id) as c:
        for tname in types:
            at = CLICK_ADDRESS_TYPES.get(tname)
            if not at:
                continue
            n = at.count if limit <= 0 else min(limit, at.count)
            rows: List[Dict[str, Any]] = []
            start_index = 0 if at.name in ("XD", "YD") else 1

            if at.function_code in (FC_READ_COILS, FC_READ_DISCRETE_INPUTS):
                reader = c.read_coils if at.function_code == FC_READ_COILS else c.read_discrete_inputs
                chunk = 100
                for cs in range(0, n, chunk):
                    cc = min(chunk, n - cs)
                    addr = at.start_address + cs
                    try:
                        vals = reader(addr, cc)
                    except (IOError, OSError):
                        break
                    for i, v in enumerate(vals):
                        rows.append({
                            "click_address": f"{at.name}{start_index + cs + i}",
                            "modbus_hex": f"0x{addr + i:04X}",
                            "value": bool(v),
                        })
                    if rate > 0:
                        time.sleep(rate)
            else:
                reader = c.read_input_registers if at.function_code == FC_READ_INPUT_REGISTERS else c.read_holding_registers
                chunk = max(1, 100 // at.word_size)
                for cs in range(0, n, chunk):
                    cc = min(chunk, n - cs)
                    addr = at.start_address + cs * at.word_size
                    try:
                        vals = reader(addr, cc * at.word_size)
                    except (IOError, OSError):
                        break
                    for i in range(cc):
                        off = i * at.word_size
                        regs = vals[off:off + at.word_size]
                        if len(regs) < at.word_size:
                            break
                        val = convert(regs, at.data_format)
                        rows.append({
                            "click_address": f"{at.name}{start_index + cs + i}",
                            "modbus_hex": f"0x{addr + off:04X}",
                            "value": val,
                        })
                    if rate > 0:
                        time.sleep(rate)
            results[tname] = rows
    return results


# =============================================================================
# Section: Markdown report
# =============================================================================

def build_markdown_report(host: str, payload: Dict[str, Any]) -> str:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = ["# CLICK PLC Scan Report", "",
             f"- Target: {host}", f"- Date: {ts}", f"- Tool: click_plc_scanner_gui v{APP_VERSION}", ""]

    ident = payload.get("identity")
    if ident:
        lines += ["## EtherNet/IP Identity", "", "| Attribute | Value |", "|---|---|"]
        for k in ("product_name", "vendor_name", "device_type_name", "product_code",
                  "revision", "serial_number", "status", "state", "device_ip"):
            if k in ident:
                lines.append(f"| {k.replace('_', ' ').title()} | {ident[k]} |")
        lines.append("")

    net = payload.get("network")
    if net:
        lines += ["## EtherNet/IP Network Configuration", "", "| Parameter | Value |", "|---|---|"]
        for k, v in net.items():
            if k == "_warnings":
                continue
            lines.append(f"| {k.replace('_', ' ').title()} | {v} |")
        lines.append("")

    dev = payload.get("modbus_device_info")
    if dev:
        lines += ["## Modbus Device Information (SD registers)", "", "| Parameter | Value |", "|---|---|"]
        for k, v in dev.items():
            lines.append(f"| {k.replace('_', ' ').title()} | {v} |")
        lines.append("")

    io = payload.get("modbus_io")
    if io:
        lines += ["## Modbus I/O Snapshot", ""]
        for k, v in io.items():
            lines.append(f"- {k.replace('_', ' ').title()}: {v}")
        lines.append("")

    scan = payload.get("modbus_scan")
    if scan:
        lines += ["## Modbus Register/Coil Scan", ""]
        for tname, rows in scan.items():
            at = CLICK_ADDRESS_TYPES.get(tname)
            lines.append(f"### {tname} - {at.description if at else ''} ({len(rows)} addresses)")
            lines += ["", "| Address | Modbus | Value |", "|---|---|---|"]
            for r in rows:
                lines.append(f"| {r['click_address']} | {r['modbus_hex']} | {r['value']} |")
            lines.append("")

    lines += ["---", "*Authorized security testing only.*", ""]
    return "\n".join(lines)


# =============================================================================
# Section: Flask app
# =============================================================================

def create_app():
    from flask import Flask, request, jsonify, Response

    app = Flask(__name__)

    @app.route("/")
    def index():
        return Response(INDEX_HTML, mimetype="text/html")

    @app.route("/api/address_types")
    def address_types():
        return jsonify({
            "types": [
                {"name": n, "description": a.description, "fc": a.function_code,
                 "count": a.count, "format": a.data_format}
                for n, a in CLICK_ADDRESS_TYPES.items()
            ],
            "common": COMMON_TYPES,
        })

    def _common(req):
        host = validate_host(req.get("host", ""))
        timeout = float(clamp(req.get("timeout", 5), 1, 60, 5))
        return host, timeout

    @app.route("/api/enip_identity", methods=["POST"])
    def api_enip_identity():
        req = request.get_json(force=True, silent=True) or {}
        try:
            host, timeout = _common(req)
            port = validate_port(req.get("enip_port", 44818), 44818)
            data = enip_list_identity(host, port, timeout, bool(req.get("udp", False)))
            return jsonify({"ok": True, "data": data})
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)})

    @app.route("/api/enip_network", methods=["POST"])
    def api_enip_network():
        req = request.get_json(force=True, silent=True) or {}
        try:
            host, timeout = _common(req)
            port = validate_port(req.get("enip_port", 44818), 44818)
            data = enip_get_network_info(host, port, timeout)
            return jsonify({"ok": True, "data": data})
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)})

    @app.route("/api/enip_assembly", methods=["POST"])
    def api_enip_assembly():
        req = request.get_json(force=True, silent=True) or {}
        try:
            host, timeout = _common(req)
            port = validate_port(req.get("enip_port", 44818), 44818)
            conn = clamp(req.get("connection", 1), 1, 2, 1)
            data = enip_get_assembly(host, port, timeout, conn)
            return jsonify({"ok": True, "data": data})
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)})

    @app.route("/api/modbus_device_info", methods=["POST"])
    def api_modbus_device_info():
        req = request.get_json(force=True, silent=True) or {}
        try:
            host, timeout = _common(req)
            port = validate_port(req.get("modbus_port", 502), 502)
            unit = clamp(req.get("unit_id", 0), 0, 247, 0)
            data = modbus_device_info(host, port, timeout, unit)
            return jsonify({"ok": True, "data": data})
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)})

    @app.route("/api/modbus_io", methods=["POST"])
    def api_modbus_io():
        req = request.get_json(force=True, silent=True) or {}
        try:
            host, timeout = _common(req)
            port = validate_port(req.get("modbus_port", 502), 502)
            unit = clamp(req.get("unit_id", 0), 0, 247, 0)
            coils = clamp(req.get("coil_count", 10), 1, 100, 10)
            regs = clamp(req.get("reg_count", 10), 1, 100, 10)
            data = modbus_io_snapshot(host, port, timeout, unit, coils, regs)
            return jsonify({"ok": True, "data": data})
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)})

    @app.route("/api/modbus_scan", methods=["POST"])
    def api_modbus_scan():
        req = request.get_json(force=True, silent=True) or {}
        try:
            host, timeout = _common(req)
            port = validate_port(req.get("modbus_port", 502), 502)
            unit = clamp(req.get("unit_id", 0), 0, 247, 0)
            limit = clamp(req.get("limit", 20), 0, 4500, 20)
            rate = RATE_PRESETS.get(req.get("rate", "normal"), 0.05)
            types = [t.strip().upper() for t in (req.get("types") or []) if t.strip().upper() in CLICK_ADDRESS_TYPES]
            if not types:
                types = COMMON_TYPES
            data = modbus_scan_types(host, port, timeout, unit, types, limit, rate)
            return jsonify({"ok": True, "data": data})
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)})

    @app.route("/api/report", methods=["POST"])
    def api_report():
        req = request.get_json(force=True, silent=True) or {}
        try:
            host = validate_host(req.get("host", ""))
            payload = req.get("payload", {})
            md = build_markdown_report(host, payload)
            safe = re.sub(r"[^A-Za-z0-9_.-]", "_", host)
            fname = f"click_scan_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
            with open(fname, "w", encoding="utf-8") as f:
                f.write(md)
            return jsonify({"ok": True, "markdown": md, "filename": fname})
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)})

    return app


# The single-page GUI (kept inline so the app is one file).
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CLICK PLC Scanner</title>
<style>
  :root { --bg:#0f1420; --panel:#1a2130; --panel2:#232c3d; --ink:#e6ebf2;
          --muted:#8a97ad; --accent:#4da3ff; --good:#37d67a; --bad:#ff5c73;
          --warn:#ffb454; --line:#2c3648; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
         background:var(--bg); color:var(--ink); }
  header { background:linear-gradient(90deg,#14243d,#111826); padding:14px 20px;
           border-bottom:1px solid var(--line); display:flex; align-items:center; gap:14px; }
  header h1 { font-size:17px; margin:0; font-weight:650; }
  header .tag { font-size:11px; color:var(--muted); border:1px solid var(--line);
                padding:2px 8px; border-radius:20px; }
  .warn-banner { background:#3a2a10; color:var(--warn); font-size:12.5px;
                 padding:8px 20px; border-bottom:1px solid var(--line); }
  .wrap { display:grid; grid-template-columns:340px 1fr; gap:0; min-height:calc(100vh - 92px); }
  .side { background:var(--panel); border-right:1px solid var(--line); padding:16px; overflow:auto; }
  .main { padding:16px 20px; overflow:auto; }
  .card { background:var(--panel2); border:1px solid var(--line); border-radius:10px;
          padding:14px; margin-bottom:14px; }
  .card h3 { margin:0 0 10px; font-size:13px; text-transform:uppercase;
             letter-spacing:.5px; color:var(--muted); }
  label { display:block; font-size:12px; color:var(--muted); margin:8px 0 3px; }
  input, select { width:100%; padding:8px 9px; background:#0e1420; color:var(--ink);
                  border:1px solid var(--line); border-radius:7px; font-size:13px; }
  .row2 { display:grid; grid-template-columns:1fr 1fr; gap:8px; }
  .row3 { display:grid; grid-template-columns:1fr 1fr 1fr; gap:8px; }
  button { cursor:pointer; border:none; border-radius:7px; padding:8px 12px;
           font-size:13px; font-weight:600; background:var(--panel); color:var(--ink);
           border:1px solid var(--line); width:100%; margin-top:8px; }
  button:hover { border-color:var(--accent); }
  button.primary { background:var(--accent); color:#052038; border-color:var(--accent); }
  button.ghost { background:transparent; }
  .btns2 { display:grid; grid-template-columns:1fr 1fr; gap:8px; }
  .chk { display:flex; align-items:center; gap:6px; font-size:12px; color:var(--ink); margin-top:8px; }
  .chk input { width:auto; }
  .typegrid { display:grid; grid-template-columns:1fr 1fr 1fr; gap:4px 10px; margin-top:6px; }
  .typegrid label { display:flex; align-items:center; gap:5px; color:var(--ink); margin:2px 0; font-size:12px; }
  .typegrid input { width:auto; }
  .result { background:var(--panel2); border:1px solid var(--line); border-radius:10px;
            margin-bottom:14px; overflow:hidden; }
  .result .head { padding:10px 14px; border-bottom:1px solid var(--line); display:flex;
                  justify-content:space-between; align-items:center; }
  .result .head .name { font-weight:650; }
  .result .body { padding:12px 14px; }
  table { width:100%; border-collapse:collapse; font-size:12.5px; }
  th, td { text-align:left; padding:5px 8px; border-bottom:1px solid var(--line); }
  th { color:var(--muted); font-weight:600; }
  .kv td:first-child { color:var(--muted); width:40%; }
  .pill { font-size:11px; padding:2px 8px; border-radius:20px; border:1px solid var(--line); }
  .pill.ok { color:var(--good); border-color:#1f5e3a; }
  .pill.err { color:var(--bad); border-color:#5e1f2c; }
  .log { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px;
         background:#0b0f18; border:1px solid var(--line); border-radius:8px; padding:10px;
         height:150px; overflow:auto; white-space:pre-wrap; color:#a9c7ff; }
  .muted { color:var(--muted); font-size:12px; }
  .grp { max-height:220px; overflow:auto; }
  .mono { font-family:ui-monospace,Menlo,monospace; }
  .wrapbits { word-break:break-all; }
  a { color:var(--accent); }
</style>
</head>
<body>
<header>
  <h1>CLICK PLC Scanner</h1>
  <span class="tag">Modbus TCP + EtherNet/IP</span>
  <span class="tag">native engine</span>
</header>
<div class="warn-banner">Authorized testing only. Scanning ICS/OT devices can disrupt operations &mdash; confirm the target is in scope.</div>

<div class="wrap">
  <div class="side">
    <div class="card">
      <h3>Target</h3>
      <label>Host / IP</label>
      <input id="host" value="192.168.0.10" placeholder="192.168.0.10">
      <div class="row2">
        <div><label>Modbus port</label><input id="modbus_port" value="502"></div>
        <div><label>ENIP port</label><input id="enip_port" value="44818"></div>
      </div>
      <div class="row3">
        <div><label>Unit ID</label><input id="unit_id" value="0"></div>
        <div><label>Timeout s</label><input id="timeout" value="5"></div>
        <div><label>Rate</label>
          <select id="rate"><option>normal</option><option>moderate</option><option>slow</option></select>
        </div>
      </div>
    </div>

    <div class="card">
      <h3>EtherNet/IP</h3>
      <button onclick="run('enip_identity')">Read Identity (List Identity)</button>
      <button onclick="run('enip_network')">Read Network Config (CIP)</button>
      <div class="row2" style="margin-top:8px;">
        <button class="ghost" onclick="run('enip_assembly',{connection:1})">Assembly C1</button>
        <button class="ghost" onclick="run('enip_assembly',{connection:2})">Assembly C2</button>
      </div>
      <label class="chk"><input type="checkbox" id="udp"> Use UDP for List Identity</label>
    </div>

    <div class="card">
      <h3>Modbus</h3>
      <button onclick="run('modbus_device_info')">Device Info (SD registers)</button>
      <div class="row2">
        <div><label>Coil count</label><input id="coil_count" value="10"></div>
        <div><label>Reg count</label><input id="reg_count" value="10"></div>
      </div>
      <button onclick="run('modbus_io')">I/O Snapshot (X / Y / DS / DD)</button>
    </div>

    <div class="card">
      <h3>Modbus register scan</h3>
      <label>Max addresses per type</label>
      <input id="limit" value="20">
      <div class="typegrid" id="typegrid"></div>
      <button onclick="runScan()">Scan selected types</button>
    </div>

    <div class="card">
      <h3>Batch</h3>
      <button class="primary" onclick="runAll()">Run All (identity, network, device info, I/O)</button>
      <button onclick="makeReport()">Build Markdown report</button>
      <button class="ghost" onclick="clearResults()">Clear results</button>
    </div>
  </div>

  <div class="main">
    <div class="card">
      <h3>Activity log</h3>
      <div class="log" id="log"></div>
    </div>
    <div id="results"></div>
  </div>
</div>

<script>
const last = {};   // stores last successful data per scan for the report
const $ = id => document.getElementById(id);

function logline(msg, cls) {
  const el = $('log');
  const t = new Date().toLocaleTimeString();
  el.innerHTML += `<div style="color:${cls||'#a9c7ff'}">[${t}] ${msg}</div>`;
  el.scrollTop = el.scrollHeight;
}
function baseCfg() {
  return {
    host: $('host').value.trim(),
    modbus_port: $('modbus_port').value.trim(),
    enip_port: $('enip_port').value.trim(),
    unit_id: $('unit_id').value.trim(),
    timeout: $('timeout').value.trim(),
    rate: $('rate').value,
    udp: $('udp').checked,
    coil_count: $('coil_count').value.trim(),
    reg_count: $('reg_count').value.trim(),
  };
}
function esc(s){ return String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])); }

function kvTable(obj) {
  let rows = '';
  for (const [k,v] of Object.entries(obj)) {
    if (k === '_warnings') continue;
    rows += `<tr><td>${esc(k.replace(/_/g,' '))}</td><td class="mono">${esc(Array.isArray(v)?v.join(', '):v)}</td></tr>`;
  }
  let warn = '';
  if (obj._warnings && obj._warnings.length)
    warn = `<div class="muted" style="margin-top:8px;color:var(--warn)">${esc(obj._warnings.join(' | '))}</div>`;
  return `<table class="kv">${rows}</table>${warn}`;
}

function resultCard(title, ok, inner) {
  const wrap = document.createElement('div');
  wrap.className = 'result';
  wrap.innerHTML = `<div class="head"><span class="name">${esc(title)}</span>
     <span class="pill ${ok?'ok':'err'}">${ok?'OK':'ERROR'}</span></div>
     <div class="body">${inner}</div>`;
  $('results').prepend(wrap);
}

const TITLES = {
  enip_identity:'EtherNet/IP Identity', enip_network:'EtherNet/IP Network Config',
  enip_assembly:'EtherNet/IP Assembly', modbus_device_info:'Modbus Device Info',
  modbus_io:'Modbus I/O Snapshot'
};

async function run(kind, extra) {
  const cfg = Object.assign(baseCfg(), extra||{});
  logline(`${kind}: requesting ${cfg.host} ...`);
  try {
    const r = await fetch('/api/'+kind, {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(cfg)});
    const j = await r.json();
    if (!j.ok) { logline(`${kind}: ${j.error}`, '#ff8a9a'); resultCard(TITLES[kind]||kind, false, `<div class="muted">${esc(j.error)}</div>`); return; }
    logline(`${kind}: ok`, '#7ee2a8');
    renderResult(kind, j.data, cfg);
    stashForReport(kind, j.data);
  } catch(e) { logline(`${kind}: ${e}`, '#ff8a9a'); }
}

function renderResult(kind, data, cfg) {
  if (kind === 'enip_assembly') {
    if (data.error) { resultCard(`Assembly C${data.connection}`, false, `<div class="muted">${esc(data.error)}</div>`); return; }
    const inner = `<table class="kv">
      <tr><td>instance</td><td class="mono">${data.instance}</td></tr>
      <tr><td>size</td><td class="mono">${data.size} bytes</td></tr></table>
      <label>Hex</label><div class="mono wrapbits">${esc(data.hex)}</div>
      <label>INT16</label><div class="mono wrapbits">${esc((data.int16||[]).join(', '))}</div>
      <label>INT32</label><div class="mono wrapbits">${esc((data.int32||[]).join(', '))}</div>
      <label>FLOAT</label><div class="mono wrapbits">${esc((data.float||[]).join(', '))}</div>`;
    resultCard(`Assembly C${data.connection}`, true, inner);
    return;
  }
  resultCard(TITLES[kind]||kind, true, kvTable(data));
}

function stashForReport(kind, data) {
  if (kind==='enip_identity') last.identity = data;
  else if (kind==='enip_network') last.network = data;
  else if (kind==='modbus_device_info') last.modbus_device_info = data;
  else if (kind==='modbus_io') last.modbus_io = data;
}

async function runScan() {
  const cfg = baseCfg();
  cfg.limit = $('limit').value.trim();
  cfg.types = [...document.querySelectorAll('.tchk:checked')].map(c=>c.value);
  if (!cfg.types.length) { logline('scan: no types selected (using common set)'); }
  logline(`modbus_scan: ${cfg.types.join(',')||'common'} ...`);
  try {
    const r = await fetch('/api/modbus_scan', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify(cfg)});
    const j = await r.json();
    if (!j.ok) { logline('scan: '+j.error, '#ff8a9a'); return; }
    last.modbus_scan = j.data;
    let inner = '';
    for (const [t, rows] of Object.entries(j.data)) {
      inner += `<label>${esc(t)} &mdash; ${rows.length} addresses</label>`;
      if (rows.length) {
        inner += '<div class="grp"><table><tr><th>Address</th><th>Modbus</th><th>Value</th></tr>';
        for (const row of rows) inner += `<tr><td>${esc(row.click_address)}</td><td class="mono">${esc(row.modbus_hex)}</td><td class="mono">${esc(row.value)}</td></tr>`;
        inner += '</table></div>';
      }
    }
    resultCard('Modbus register scan', true, inner||'<div class="muted">no data</div>');
    logline('scan: ok', '#7ee2a8');
  } catch(e){ logline('scan: '+e, '#ff8a9a'); }
}

async function runAll() {
  logline('Run All: starting sequence');
  await run('enip_identity');
  await run('enip_network');
  await run('modbus_device_info');
  await run('modbus_io');
  logline('Run All: complete', '#7ee2a8');
}

async function makeReport() {
  if (!Object.keys(last).length) { logline('report: run a scan first', '#ffb454'); return; }
  const r = await fetch('/api/report', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({host:$('host').value.trim(), payload:last})});
  const j = await r.json();
  if (!j.ok) { logline('report: '+j.error, '#ff8a9a'); return; }
  logline('report: saved '+j.filename, '#7ee2a8');
  resultCard('Markdown report ('+j.filename+')', true, '<pre class="mono wrapbits" style="white-space:pre-wrap">'+esc(j.markdown)+'</pre>');
}

function clearResults(){ $('results').innerHTML=''; for (const k in last) delete last[k]; logline('results cleared'); }

async function loadTypes() {
  const r = await fetch('/api/address_types'); const j = await r.json();
  const grid = $('typegrid');
  grid.innerHTML = j.types.map(t =>
    `<label title="${esc(t.description)} (FC${t.fc}, ${t.count})">
       <input type="checkbox" class="tchk" value="${t.name}" ${j.common.includes(t.name)?'checked':''}>${t.name}</label>`
  ).join('');
}
loadTypes();
logline('Ready. Configure the target and choose a scan.');
</script>
</body>
</html>
"""


# =============================================================================
# Section: Self-test (offline parser verification)
# =============================================================================

def _build_fake_list_identity() -> bytes:
    name = b"CLICK C2-03CPU-2"
    item = struct.pack("<H", 1)                 # encap protocol version
    item += struct.pack(">HH", 2, 44818)        # sin_family, sin_port (big-endian)
    item += bytes([192, 168, 0, 10])            # sin_addr
    item += b"\x00" * 8                          # sin_zero
    item += struct.pack("<H", 482)              # vendor id (Koyo/AutomationDirect)
    item += struct.pack("<H", 14)               # device type
    item += struct.pack("<H", 1234)             # product code
    item += bytes([1, 1])                        # revision 1.1
    item += struct.pack("<H", 0x0030)           # status
    item += struct.pack("<I", 0x35BF2B44)       # serial
    item += bytes([len(name)]) + name           # product name
    item += bytes([0x03])                        # state
    payload = struct.pack("<H", 1)              # item count
    payload += struct.pack("<H", 0x000C)        # type id (CIP identity)
    payload += struct.pack("<H", len(item)) + item
    return _enip_header(ENIP_LIST_IDENTITY, payload)


def _build_fake_rr_reply(attr_data: bytes, status: int = 0) -> bytes:
    reply = bytes([CIP_GET_ATTRIBUTE_SINGLE | 0x80, 0x00, status, 0x00]) + attr_data
    cpf = struct.pack("<HH", 0x0000, 0x0000)
    cpf += struct.pack("<HH", 0x00B2, len(reply)) + reply
    return struct.pack("<IH", 0, 0) + struct.pack("<H", 2) + cpf


def selftest() -> int:
    failures = 0

    def check(label, cond):
        nonlocal failures
        print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
        if not cond:
            failures += 1

    print("ENIP List Identity parser:")
    ident = _parse_list_identity(_build_fake_list_identity())
    check("vendor 482 -> AutomationDirect name", "AutomationDirect" in ident["vendor_name"])
    check("device type PLC", ident["device_type"] == 14)
    check("product code 1234", ident["product_code"] == 1234)
    check("revision 1.1", ident["revision"] == "1.1")
    check("serial 0x35BF2B44", ident["serial_number"] == "0x35BF2B44")
    check("product name", ident["product_name"] == "CLICK C2-03CPU-2")
    check("device ip 192.168.0.10", ident["device_ip"] == "192.168.0.10")
    check("state 0x03", ident["state"] == "0x03")

    print("CIP RR reply parser:")
    body = _build_fake_rr_reply(bytes([192, 168, 0, 10, 255, 255, 255, 0, 192, 168, 0, 1]))
    st, data = EnipCipClient._parse_rr_reply(body)
    ip = ".".join(str(b) for b in reversed(data[0:4]))
    check("status success", st == 0)
    check("tcpip reversed ip -> 10.0.168.192", ip == "10.0.168.192")
    body_err = _build_fake_rr_reply(b"", status=0x16)
    st2, _ = EnipCipClient._parse_rr_reply(body_err)
    check("error status 0x16 surfaced", st2 == 0x16)

    print("Modbus conversions:")
    check("int16 signed 0xFFFF -> -1", to_int16(0xFFFF) == -1)
    check("int32 low-word-first [0x0000,0x0001] -> 65536", to_int32([0x0000, 0x0001]) == 65536)
    check("int32 signed", to_int32([0xFFFF, 0xFFFF]) == -1)
    fval = to_float([0x0000, 0x3F80])  # 1.0 in low-word-first order
    check("float low-word-first -> 1.0", abs(fval - 1.0) < 1e-6)
    check("hex 2-word", to_hex([0x1234, 0xABCD]) == "0xABCD1234")

    print("Modbus bit unpacking:")
    bits = ModbusClient._bits(bytes([0b00001010]), 4)
    check("bits LSB-first [F,T,F,T]", bits == [False, True, False, True])

    print("CLICK address map:")
    check("DS full range 4500", CLICK_ADDRESS_TYPES["DS"].count == 4500)
    check("Y0 base 0x2000 coils", CLICK_ADDRESS_TYPES["Y0"].start_address == 0x2000)
    check("SD firmware addr 0xF004", SD_FIRMWARE == 0xF004)
    check("SD MAC addr 0xF0BB", SD_MAC == 0xF0BB)

    print("Markdown report builder:")
    md = build_markdown_report("192.168.0.10", {"identity": ident,
                                                "network": {"ip_address": "192.168.0.10"}})
    check("report has identity section", "## EtherNet/IP Identity" in md)
    check("report has target", "192.168.0.10" in md)

    print(f"\n{'ALL TESTS PASSED' if failures == 0 else str(failures) + ' TEST(S) FAILED'}")
    return 1 if failures else 0


# =============================================================================
# Section: Entry point
# =============================================================================

def main() -> int:
    parser = argparse.ArgumentParser(description="CLICK PLC Scanner web GUI")
    parser.add_argument("--host", default="127.0.0.1", help="Interface to bind the GUI (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Port for the GUI (default 5000)")
    parser.add_argument("--selftest", action="store_true", help="Run offline parser tests and exit")
    args = parser.parse_args()

    if args.selftest:
        return selftest()

    try:
        app = create_app()
    except ImportError:
        print("Flask is required. Install it with:  pip install flask")
        return 1

    print(f"CLICK PLC Scanner GUI v{APP_VERSION}")
    print(f"Open http://{args.host if args.host != '0.0.0.0' else '127.0.0.1'}:{args.port} in your browser")
    print("Authorized testing only. Ctrl+C to stop.")
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
