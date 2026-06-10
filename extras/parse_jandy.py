#!/usr/bin/env python3
"""
parse_jandy.py — Decode Jandy RS485 packets from an aqualinkd log file or a
live serial-style handle (e.g. a pty created by socat against an EW11, or a
real /dev/tty*).

Usage:
    extras/parse_jandy.py path/to/aqualinkd.log
    extras/parse_jandy.py /tmp/ttyEW11
    extras/parse_jandy.py --stream /tmp/ttyEW11
    extras/parse_jandy.py --log  path/to/aqualinkd.log
    cat captured.bin | extras/parse_jandy.py -

Mode is auto-detected from the path (char device / fifo / pipe → stream,
regular file → log). Use --stream / --log to override.

Framing and command/device mappings mirror source/aq_serial.{c,h} and
source/rs_devices.h.
"""

import argparse
import os
import re
import stat
import sys
import time
from dataclasses import dataclass
from typing import Iterator, Optional

# --- Framing constants (aq_serial.h) ----------------------------------------
NUL, DLE, STX, ETX = 0x00, 0x10, 0x02, 0x03

PKT_DEST, PKT_CMD = 2, 3

# --- Jandy command table (mirrors get_jandy_packet_type in aq_serial.c) -----
JANDY_CMDS = {
    0x00: "Probe",
    0x01: "Ack",
    0x02: "Status",
    0x03: "Message",
    0x04: "Lng Message",
    0x08: "PDA Hlight / MsgLoopSt",
    0x09: "PDA Clear",
    0x0c: "LXi heater ping",
    0x0d: "LXi status",
    0x0f: "PDA Shiftlines",
    0x10: "PDA HlightChars",
    0x11: "SWG %",
    0x13: "RSSA DevStatus",
    0x14: "GetID",
    0x16: "SWG PPM",
    0x1b: "PDA Init (*guess*)",
    0x1f: "ePump Status",
    0x23: "iAq PageStart",
    0x24: "iAq pButton / iAqualnk sendCmd",
    0x25: "iAq pMessage / setDevice",
    0x26: "iAq TableMsg",
    0x28: "iAq PageEnd",
    0x29: "iAq init",
    0x2c: "iAq Popup message",
    0x2d: "iAq ProductName",
    0x30: "iAq Poll",
    0x31: "iAq receive ready",
    0x40: "iAq PageContinue",
    0x44: "ePump set RPM",
    0x45: "ePump get Watts",
    0x53: "iAqalnk Poll",
    0x70: "iAq Main status",
    0x71: "iAq 1Tch status",
    0x72: "iAq AUX status",
    0x73: "iAqalnk rec ready",
}

# --- SWG / AquaRite status codes (aq_serial.h SWG_STATUS_*) -----------------
SWG_STATUS = {
    0x00: "ON",
    0x01: "NO_FLOW",
    0x02: "LOW_SALT",
    0x04: "HIGH_SALT",
    0x08: "CLEAN_CELL",
    0x09: "TURNING_OFF",
    0x10: "HIGH_CURRENT",
    0x20: "LOW_VOLTS",
    0x40: "LOW_TEMP",
    0x80: "CHECK_PCB",
    0xFD: "GENFAULT",
    0xFE: "UNKNOWN",
    0xFF: "OFF",
}

# 5 status bytes × 4 LEDs/byte = 20 LEDs (allbutton.c processLEDstate)
LED_STATE = {0: "OFF", 1: "ON", 2: "FLASH", 3: "FLASH"}

# --- Device ID ranges (rs_devices.h + aq_serial.h device masks) -------------
DEVICE_RANGES = [
    (0x00, 0x03, "Master"),
    (0x08, 0x0B, "AllButton"),
    (0x20, 0x23, "SpaRemote"),
    (0x28, 0x2B, "RemotePwrCenter"),
    (0x30, 0x33, "AqualinkTouch"),
    (0x38, 0x3B, "LX Heater"),
    (0x40, 0x43, "OneTouch"),
    (0x48, 0x49, "RSSerialAdapter"),
    (0x50, 0x53, "SWG (AquaRite)"),
    (0x58, 0x5B, "PC Dock"),
    (0x60, 0x63, "PDA"),
    (0x68, 0x6B, "JXi Heater"),
    (0x70, 0x73, "HeatPump"),
    (0x78, 0x7B, "Jandy ePump"),
    (0x80, 0x83, "ChemLink"),
    (0x84, 0x87, "ChemAnalyzer"),
    (0x88, 0x8B, "Heater"),
    (0xA0, 0xA3, "iAqualink"),
    (0xE0, 0xE3, "Jandy ePump (ext)"),
    (0xF0, 0xF4, "Jandy Light"),
]


def device_name(dev_id: int) -> str:
    for lo, hi, name in DEVICE_RANGES:
        if lo <= dev_id <= hi:
            return name
    return f"Unknown (0x{dev_id:02x})"


# Width of the widest "[<name>]" tag, used to align command columns.
_DEST_TAG_WIDTH = max(len(name) for _, _, name in DEVICE_RANGES) + 2


# --- Frame extractor: byte stream → packets ---------------------------------
class Framer:
    """Stateful byte→packet framer for Jandy DLE-stuffed frames."""

    def __init__(self):
        self.buf = bytearray()
        self.started = False
        self.last_was_dle = False

    def feed(self, data: bytes) -> Iterator[bytes]:
        for b in data:
            pkt = self._step(b)
            if pkt is not None:
                yield pkt

    def _step(self, b: int) -> Optional[bytes]:
        # DLE-stuffed framing: DLE NUL is an escaped DLE inside data.
        if self.last_was_dle and b == NUL:
            self.last_was_dle = False
            return None
        if self.last_was_dle:
            # First-byte case mirrors aq_serial.c: start writing at index 1
            if len(self.buf) == 0:
                self.buf.append(DLE)
            self.buf.append(b)
            if b == STX and not self.started:
                self.started = True
                self.last_was_dle = False
                return None
            if b == ETX and self.started:
                pkt = bytes(self.buf)
                self._reset()
                return pkt
            self.last_was_dle = False
            return None

        if self.started:
            self.buf.append(b)

        if b == DLE:
            self.last_was_dle = True

        return None

    def _reset(self):
        self.buf = bytearray()
        self.started = False
        self.last_was_dle = False


# --- Decode + pretty-print one packet ---------------------------------------
@dataclass
class Decoded:
    dest: int
    cmd: int
    cmd_name: str
    dest_name: str
    data: bytes
    ok: bool
    raw: bytes
    chk_reported: int
    chk_calculated: int

    def format(self, timestamp: str = "") -> str:
        prefix = f"{timestamp} " if timestamp else ""
        payload = decode_payload(self)
        # cmd_name is already "Unknown 0xXX" for unrecognised commands.
        dest_tag = f"[{self.dest_name}]".ljust(_DEST_TAG_WIDTH)
        line = f"{prefix}{dest_tag} {self.cmd_name}"
        if payload is not None:
            line = f"{line} {payload}"
        if not self.ok:
            hex_view = "|".join(f"{b:02x}" for b in self.raw)
            line = (f"{line}  "
                    f"0x{self.chk_reported:02x} != 0x{self.chk_calculated:02x} "
                    f"raw: {hex_view}")
        return line


def decode(pkt: bytes) -> Optional[Decoded]:
    # Jandy: DLE STX DEST CMD DATA... CHK DLE ETX
    if len(pkt) < 5 or pkt[0] != DLE or pkt[1] != STX:
        return None
    dest = pkt[PKT_DEST]
    cmd = pkt[PKT_CMD]
    data = bytes(pkt[4:-3])
    reported = pkt[-3]
    calculated = sum(pkt[:-3]) & 0xFF
    return Decoded(
        dest=dest,
        cmd=cmd,
        cmd_name=JANDY_CMDS.get(cmd, f"Unknown (0x{cmd:02x})"),
        dest_name=device_name(dest),
        data=data,
        ok=(reported == calculated),
        raw=pkt,
        chk_reported=reported,
        chk_calculated=calculated,
    )


# --- Per-command payload decoders -------------------------------------------
# These mirror the field layouts in source/devices_jandy.c,
# source/allbutton.c and source/iaqtouch.c.

def _ascii(b: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b).rstrip()


def _decode_led_status(data: bytes) -> str:
    """CMD_STATUS: first 5 data bytes encode 20 LEDs, 2 bits each
    (LSB-first within a byte): 00 OFF, 01 ON, 1x FLASH.
    See allbutton.c processLEDstate."""
    if len(data) < 5:
        return f"status (short, {len(data)}B): {data.hex()}"
    leds = []
    i = 1
    for byte in data[:5]:
        for bit in range(0, 8, 2):
            pair = (byte >> bit) & 0b11
            state = LED_STATE.get(pair, "?")
            if state != "OFF":
                leds.append(f"#{i}={state}")
            i += 1
    extra = data[5:]
    tail = f"  extra={extra.hex()}" if extra else ""
    on_str = ", ".join(leds) if leds else "(all OFF)"
    return f"LEDs: {on_str}{tail}"


def _decode_jandy_message(data: bytes) -> str:
    """CMD_MSG / CMD_MSG_LONG: data[0] is line index, data[1:] is ASCII."""
    if not data:
        return "message: (empty)"
    idx = data[0]
    text = _ascii(data[1:17])
    label = {0: "full", 1: "long-1", 2: "long-2", 3: "long-3",
             4: "long-4", 5: "long-5"}.get(idx, f"idx=0x{idx:02x}")
    return f"message[{label}]: {text!r}"


def _decode_swg_percent(data: bytes) -> str:
    """CMD_PERCENT to SWG: data[0] is %; 0xff = service/timeout sentinel.
    Above 100 = boost (see devices_jandy.c)."""
    if not data:
        return "swg %: (empty)"
    pct = data[0]
    if pct == 0xFF:
        return "swg %: 0xff (sentinel — service/timeout)"
    if pct > 100:
        return f"swg %: {pct} (boost)"
    return f"swg %: {pct}"


def _decode_swg_ppm(data: bytes) -> str:
    """CMD_PPM from SWG: data[0]=ppm/100, data[1]=device status."""
    if len(data) < 2:
        return f"swg ppm (short, {len(data)}B): {data.hex()}"
    ppm = data[0] * 100
    status = data[1]
    name = SWG_STATUS.get(status, f"0x{status:02x}")
    return f"swg ppm: {ppm}, status: 0x{status:02x} ({name})"


def _decode_epump_status(data: bytes) -> str:
    """CMD_EPUMP_STATUS (from Jandy ePump):
    data[0]=subcmd (0x44 RPM, 0x45 Watts),
    RPM  = (data[3] << 8 | data[2]) / 4
    Watts= (data[4] << 8 | data[3])
    See devices_jandy.c processPacketFromJandyPump."""
    if not data:
        return "epump status: (empty)"
    sub = data[0]
    if sub == 0x44 and len(data) >= 4:
        rpm = ((data[3] << 8) | data[2]) // 4
        return f"epump status: sub=0x44 (RPM) -> {rpm} RPM"
    if sub == 0x45 and len(data) >= 5:
        watts = (data[4] << 8) | data[3]
        return f"epump status: sub=0x45 (Watts) -> {watts} W"
    return f"epump status: sub=0x{sub:02x} data={data[1:].hex()}"


def _decode_epump_set_rpm(data: bytes) -> str:
    """CMD_EPUMP_RPM to Jandy ePump: RPM = (data[2] << 8 | data[1]) / 4."""
    if len(data) < 3:
        return f"set rpm (short, {len(data)}B): {data.hex()}"
    rpm = ((data[2] << 8) | data[1]) // 4
    return f"set rpm: {rpm}"


def _decode_jxi_ping(data: bytes) -> str:
    """CMD_JXI_PING to JXi heater. See processPacketToJandyJXiHeater.
    data[0]=mode, data[1]=pool SP, data[2]=spa SP, data[3]=water temp (0xff=off)."""
    if len(data) < 4:
        return f"jxi ping (short, {len(data)}B): {data.hex()}"
    mode = data[0]
    mode_name = {0x00: "idle", 0x10: "online", 0x11: "pool", 0x12: "spa",
                 0x19: "heat-pool", 0x1a: "heat-spa"}.get(mode, f"0x{mode:02x}")
    pool_sp, spa_sp, water = data[1], data[2], data[3]
    water_str = "off" if water == 0xFF else f"{water}°"
    return (f"jxi: mode={mode_name}, pool SP={pool_sp}°, "
            f"spa SP={spa_sp}°, water={water_str}")


def _decode_jxi_status(data: bytes) -> str:
    """CMD_JXI_STATUS from JXi: data[2]=err_status (0=ok)."""
    if len(data) < 3:
        return f"jxi status (short, {len(data)}B): {data.hex()}"
    err = data[2]
    err_name = {0x00: "OK", 0x02: "H20 sensor", 0x08: "AUX monitor",
                0x10: "high limit"}.get(err, f"0x{err:02x}")
    return f"jxi status: state=0x{data[0]:02x}, err={err_name}"


def _decode_iaq_page_msg(data: bytes) -> str:
    """CMD_IAQ_PAGE_MSG: data[0]=line index, data[1:] is ASCII text."""
    if not data:
        return "iaq page msg: (empty)"
    return f"iaq page msg[line {data[0]}]: {_ascii(data[1:])!r}"


def _decode_iaq_table_msg(data: bytes) -> str:
    """CMD_IAQ_TABLE_MSG: data[0]=?, data[1]=line index, data[2:] is ASCII."""
    if len(data) < 2:
        return "iaq table msg: (empty)"
    return f"iaq table msg[line {data[1]}]: {_ascii(data[2:])!r}"


def _decode_iaq_page_button(data: bytes) -> str:
    """CMD_IAQ_PAGE_BUTTON (from iaqtouch.c PKT_IAQT_BUT*):
    data[0]=button index, data[1]=state, data[2]=unknown,
    data[3]=type, data[4:]=label."""
    if len(data) < 5:
        return f"iaq button (short, {len(data)}B): {data.hex()}"
    idx, state, _u, btype = data[0], data[1], data[2], data[3]
    state_name = {0x00: "OFF", 0x01: "ON", 0x02: "FLASH",
                  0x03: "ENABLE", 0x0d: "keycode"}.get(state, f"0x{state:02x}")
    label = _ascii(data[4:])
    return (f"iaq button #{idx}: state={state_name} "
            f"type=0x{btype:02x} label={label!r}")


JANDY_PAYLOAD_DECODERS = {
    0x02: _decode_led_status,
    0x03: _decode_jandy_message,
    0x04: _decode_jandy_message,
    0x0c: _decode_jxi_ping,
    0x0d: _decode_jxi_status,
    0x11: _decode_swg_percent,
    0x16: _decode_swg_ppm,
    0x1f: _decode_epump_status,
    0x24: _decode_iaq_page_button,
    0x25: _decode_iaq_page_msg,
    0x26: _decode_iaq_table_msg,
    0x2c: _decode_iaq_page_msg,  # popup message — same shape as page msg
    0x2d: _decode_iaq_page_msg,  # title message
    0x44: _decode_epump_set_rpm,
}


def decode_payload(d: Decoded) -> Optional[str]:
    # Still decode bad-checksum packets — the field layout is independent of
    # the checksum and helps when triaging garbled captures. The leading
    # "!!" / "(BAD)" markers already flag the packet's reliability.
    fn = JANDY_PAYLOAD_DECODERS.get(d.cmd)
    if fn is None:
        return None
    try:
        return fn(d.data)
    except (IndexError, ValueError) as e:
        return f"(decode error: {e})"


# --- Log-file mode ----------------------------------------------------------
HEX_RE = re.compile(r"HEX:\s*((?:0x[0-9a-fA-F]{2}\|)+)")
TS_RE = re.compile(r"^(\w{3}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+[AP]M)")


def parse_log(path: str) -> Iterator[tuple[str, Decoded]]:
    """Yield (timestamp, Decoded) for each HEX: packet line in the log."""
    src = sys.stdin if path == "-" else open(path, "r", errors="replace")
    try:
        for line in src:
            m = HEX_RE.search(line)
            if not m:
                continue
            ts_m = TS_RE.match(line)
            ts = ts_m.group(1) if ts_m else ""
            hex_bytes = bytes(
                int(tok, 16) for tok in m.group(1).rstrip("|").split("|")
            )
            d = decode(hex_bytes)
            if d:
                yield ts, d
    finally:
        if src is not sys.stdin:
            src.close()


# --- Stream mode ------------------------------------------------------------
def parse_stream(path: str) -> Iterator[tuple[str, Decoded]]:
    framer = Framer()
    if path == "-":
        fd = sys.stdin.buffer
        close_after = False
    else:
        fd = open(path, "rb", buffering=0)
        close_after = True
    try:
        while True:
            chunk = fd.read(256)
            if not chunk:
                # For a regular file we'd hit EOF; for a tty/pipe, this means
                # the peer closed. In both cases, stop.
                break
            ts = time.strftime("%H:%M:%S")
            for pkt in framer.feed(chunk):
                d = decode(pkt)
                if d:
                    yield ts, d
    finally:
        if close_after:
            fd.close()


# --- Mode detection + main --------------------------------------------------
def detect_mode(path: str) -> str:
    if path == "-":
        return "stream"
    try:
        st = os.stat(path)
    except FileNotFoundError:
        sys.exit(f"parse_jandy: {path}: not found")
    m = st.st_mode
    if stat.S_ISCHR(m) or stat.S_ISBLK(m) or stat.S_ISFIFO(m) or stat.S_ISSOCK(m):
        return "stream"
    # Regular file: peek at the first chunk. If it contains NUL bytes or any
    # other non-text bytes, treat it as a raw capture; otherwise assume it's
    # an aqualinkd text log to scan for HEX: lines.
    with open(path, "rb") as f:
        head = f.read(4096)
    text_bytes = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}
    if head and any(b not in text_bytes for b in head):
        return "stream"
    return "log"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("path", help="log file, device handle, or '-' for stdin")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--log", action="store_const", const="log", dest="mode")
    mode.add_argument("--stream", action="store_const", const="stream", dest="mode")
    ap.add_argument("--only-bad", action="store_true",
                    help="Only print packets with bad checksums")
    args = ap.parse_args()

    chosen = args.mode or detect_mode(args.path)
    iterator = parse_log(args.path) if chosen == "log" else parse_stream(args.path)

    try:
        for ts, d in iterator:
            if args.only_bad and d.ok:
                continue
            print(d.format(ts))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
