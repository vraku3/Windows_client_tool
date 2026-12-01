"""Pure-Python PCAP and PCAPNG reader & writer (supports EPB opt_comment & PktMon drops)."""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Iterable, Iterator, Tuple

from modules.packet_analyzer.capture.base import RawPacket

# Classic PCAP magic numbers
_PCAP_MAGIC_LE_US = b"\xd4\xc3\xb2\xa1"
_PCAP_MAGIC_BE_US = b"\xa1\xb2\xc3\xd4"
_PCAP_MAGIC_LE_NS = b"\x4d\x3c\xb2\xa1"
_PCAP_MAGIC_BE_NS = b"\xa1\xb2\x3c\x4d"

# PCAPNG block types
_NG_SHB = 0x0A0D0D0A
_NG_IDB = 0x00000001
_NG_SPB = 0x00000003
_NG_EPB = 0x00000006

_PKTMON_MARKERS = ("dropreason", "drop reason", "pktmon", "wfp", "firewall drop")


def split_comment_and_drop(raw_comment: str) -> Tuple[str, str]:
    """Separate PktMon drop metadata from user-authored PCAPNG opt_comment."""
    if not raw_comment:
        return "", ""
    lower = raw_comment.lower()
    if any(m in lower for m in _PKTMON_MARKERS):
        return "", raw_comment.strip()
    return raw_comment.strip(), ""


def _parse_ng_options(data: bytes, endian: str) -> dict[int, list[bytes]]:
    opts: dict[int, list[bytes]] = {}
    pos = 0
    n = len(data)
    while pos + 4 <= n:
        code, length = struct.unpack_from(f"{endian}HH", data, pos)
        pos += 4
        if code == 0:  # opt_endofopt
            break
        if pos + length > n:
            break
        val = data[pos : pos + length]
        opts.setdefault(code, []).append(val)
        pad = (4 - (length % 4)) % 4
        pos += length + pad
    return opts


def _encode_ng_option(code: int, payload: bytes) -> bytes:
    pad = (4 - (len(payload) % 4)) % 4
    return struct.pack("<HH", code, len(payload)) + payload + (b"\x00" * pad)


def read_capture_file(path: str | Path) -> Iterator[RawPacket]:
    """Stream packets from a `.pcap` or `.pcapng` file."""
    data = Path(path).read_bytes()
    yield from read_capture_bytes(data)


def read_capture_bytes(data: bytes) -> Iterator[RawPacket]:
    """Stream packets from in-memory PCAP or PCAPNG bytes."""
    if len(data) < 4:
        return
    magic = data[:4]
    if magic in (_PCAP_MAGIC_LE_US, _PCAP_MAGIC_BE_US, _PCAP_MAGIC_LE_NS, _PCAP_MAGIC_BE_NS):
        yield from _read_pcap_bytes(data)
    elif struct.unpack_from("<I", data, 0)[0] == _NG_SHB:
        yield from _read_pcapng_bytes(data)
    else:
        raise ValueError("Unsupported capture file format (expected PCAP or PCAPNG).")


def _read_pcap_bytes(data: bytes) -> Iterator[RawPacket]:
    if len(data) < 24:
        return
    magic = data[:4]
    if magic == _PCAP_MAGIC_LE_US:
        endian, ts_div = "<", 1_000_000.0
    elif magic == _PCAP_MAGIC_BE_US:
        endian, ts_div = ">", 1_000_000.0
    elif magic == _PCAP_MAGIC_LE_NS:
        endian, ts_div = "<", 1_000_000_000.0
    else:
        endian, ts_div = ">", 1_000_000_000.0

    _v_maj, _v_min, _thiszone, _sigfigs, _snaplen, link_type = struct.unpack_from(
        f"{endian}HHiiii", data, 4
    )
    link_type = link_type & 0xFFFF
    pos = 24
    n = len(data)
    hdr_fmt = f"{endian}IIII"
    while pos + 16 <= n:
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack_from(hdr_fmt, data, pos)
        pos += 16
        if pos + incl_len > n:
            break
        raw = data[pos : pos + incl_len]
        pos += incl_len
        yield RawPacket(
            timestamp=ts_sec + (ts_sub / ts_div),
            raw_bytes=raw,
            orig_length=orig_len,
            link_type=link_type,
        )


def _read_pcapng_bytes(data: bytes) -> Iterator[RawPacket]:
    pos = 0
    n = len(data)
    endian = "<"
    # List of (link_type, ts_resolution_divisor) per interface ID
    interfaces: list[tuple[int, float]] = []

    while pos + 12 <= n:
        block_type = struct.unpack_from(f"{endian}I", data, pos)[0]
        if block_type == _NG_SHB:
            if pos + 12 > n:
                break
            byte_order_magic = data[pos + 8 : pos + 12]
            if byte_order_magic == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif byte_order_magic == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            block_len = struct.unpack_from(f"{endian}I", data, pos + 4)[0]
            if block_len < 28 or pos + block_len > n:
                break
            interfaces = []
            pos += block_len
            continue

        block_len = struct.unpack_from(f"{endian}I", data, pos + 4)[0]
        if block_len < 12 or pos + block_len > n:
            break
        body = data[pos + 8 : pos + block_len - 4]
        pos += block_len

        if block_type == _NG_IDB and len(body) >= 8:
            link_type, _reserved, _snaplen = struct.unpack_from(f"{endian}HHI", body, 0)
            ts_div = 1_000_000.0
            if len(body) > 8:
                opts = _parse_ng_options(body[8:], endian)
                if 9 in opts and len(opts[9][0]) >= 1:
                    res = opts[9][0][0]
                    if res & 0x80:
                        ts_div = float(2 ** (res & 0x7F))
                    else:
                        ts_div = float(10 ** res)
            interfaces.append((link_type, ts_div))

        elif block_type == _NG_EPB and len(body) >= 20:
            iface_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack_from(
                f"{endian}IIIII", body, 0
            )
            if 20 + cap_len > len(body):
                continue
            raw = body[20 : 20 + cap_len]
            link_type, ts_div = interfaces[iface_id] if iface_id < len(interfaces) else (1, 1_000_000.0)
            ts_val = (ts_hi << 32) | ts_lo
            ts = ts_val / ts_div if ts_div else 0.0

            pad = (4 - (cap_len % 4)) % 4
            opt_start = 20 + cap_len + pad
            comment, drop_reason = "", ""
            if opt_start < len(body):
                opts = _parse_ng_options(body[opt_start:], endian)
                for raw_c in opts.get(1, ()):
                    txt = raw_c.decode("utf-8", errors="replace").strip()
                    c, d = split_comment_and_drop(txt)
                    if d:
                        drop_reason = d
                    elif c:
                        comment = c

            yield RawPacket(
                timestamp=ts,
                raw_bytes=raw,
                orig_length=orig_len,
                link_type=link_type,
                comment=comment,
                drop_reason=drop_reason,
            )

        elif block_type == _NG_SPB and len(body) >= 4:
            orig_len = struct.unpack_from(f"{endian}I", body, 0)[0]
            raw = body[4 : 4 + orig_len]
            link_type = interfaces[0][0] if interfaces else 1
            yield RawPacket(
                timestamp=0.0,
                raw_bytes=raw,
                orig_length=orig_len,
                link_type=link_type,
            )


def write_pcapng_bytes(packets: Iterable[RawPacket], link_type: int = 1) -> bytes:
    """Serialize packets to a standards-compliant PCAPNG byte buffer (with opt_comment)."""
    out = bytearray()

    # 1. Section Header Block (SHB)
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb_opt = _encode_ng_option(4, b"WinClientTool Packet Analyzer") + struct.pack("<HH", 0, 0)
    shb_len = 12 + len(shb_body) + len(shb_opt)
    out += struct.pack("<II", _NG_SHB, shb_len) + shb_body + shb_opt + struct.pack("<I", shb_len)

    # 2. Interface Description Block (IDB)
    idb_body = struct.pack("<HHI", link_type, 0, 262144)
    idb_opt = _encode_ng_option(9, bytes([6])) + struct.pack("<HH", 0, 0)  # 10^-6s (microseconds)
    idb_len = 12 + len(idb_body) + len(idb_opt)
    out += struct.pack("<II", _NG_IDB, idb_len) + idb_body + idb_opt + struct.pack("<I", idb_len)

    # 3. Enhanced Packet Blocks (EPB)
    for pkt in packets:
        raw = pkt.raw_bytes
        cap_len = len(raw)
        orig_len = max(cap_len, pkt.orig_length)
        ts_us = int(pkt.timestamp * 1_000_000)
        ts_hi = (ts_us >> 32) & 0xFFFFFFFF
        ts_lo = ts_us & 0xFFFFFFFF
        pad = (4 - (cap_len % 4)) % 4

        opts = bytearray()
        if pkt.comment:
            opts += _encode_ng_option(1, pkt.comment.encode("utf-8"))
        if pkt.drop_reason:
            opts += _encode_ng_option(1, pkt.drop_reason.encode("utf-8"))
        if opts:
            opts += struct.pack("<HH", 0, 0)

        epb_body = (
            struct.pack("<IIIII", 0, ts_hi, ts_lo, cap_len, orig_len)
            + raw
            + (b"\x00" * pad)
            + bytes(opts)
        )
        epb_len = 12 + len(epb_body)
        out += struct.pack("<II", _NG_EPB, epb_len) + epb_body + struct.pack("<I", epb_len)

    return bytes(out)


def write_pcapng_file(path: str | Path, packets: Iterable[RawPacket], link_type: int = 1) -> None:
    Path(path).write_bytes(write_pcapng_bytes(packets, link_type=link_type))


def write_pcap_file(path: str | Path, packets: Iterable[RawPacket], link_type: int = 1) -> None:
    """Serialize packets to classic libpcap `.pcap` format (little-endian microseconds)."""
    out = bytearray()
    out += struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link_type)
    for pkt in packets:
        raw = pkt.raw_bytes
        ts_sec = int(pkt.timestamp)
        ts_us = int((pkt.timestamp - ts_sec) * 1_000_000)
        orig_len = max(len(raw), pkt.orig_length)
        out += struct.pack("<IIII", ts_sec, ts_us, len(raw), orig_len) + raw
    Path(path).write_bytes(bytes(out))
