"""Pure-Python Layer 4 dissectors (TCP & UDP)."""
from __future__ import annotations

import struct
from typing import Any, Optional

from modules.packet_analyzer.store.models import (
    ProtocolField,
    ProtocolLayer,
    TCP_ACK,
    TCP_CWR,
    TCP_ECE,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    TCP_URG,
)


def format_tcp_flags(flags: int) -> str:
    names = []
    if flags & TCP_SYN:
        names.append("SYN")
    if flags & TCP_ACK:
        names.append("ACK")
    if flags & TCP_PSH:
        names.append("PSH")
    if flags & TCP_FIN:
        names.append("FIN")
    if flags & TCP_RST:
        names.append("RST")
    if flags & TCP_URG:
        names.append("URG")
    if flags & TCP_ECE:
        names.append("ECE")
    if flags & TCP_CWR:
        names.append("CWR")
    return ", ".join(names) if names else "NONE"


def dissect_tcp(
    raw: bytes, offset: int, end: int
) -> tuple[Optional[ProtocolLayer], int, int, int, int, int, int, int, int, str, dict[str, Any]]:
    """Dissect TCP header.

    Returns:
        `(layer, payload_off, src_port, dst_port, flags, seq, ack, win, payload_len, info, meta)`
    """
    if end - offset < 20:
        return None, end, -1, -1, 0, 0, 0, 0, 0, "Malformed TCP", {}

    src_port, dst_port, seq, ack, off_res, flags, win, checksum, urg = struct.unpack_from(
        "!HHIIBBHHH", raw, offset
    )
    hdr_len = ((off_res >> 4) & 0x0F) * 4
    if hdr_len < 20 or offset + hdr_len > end:
        hdr_len = min(20, end - offset)

    payload_off = offset + hdr_len
    payload_len = max(0, end - payload_off)
    flag_str = format_tcp_flags(flags)
    info = f"{src_port} -> {dst_port} [{flag_str}] Seq={seq} Ack={ack} Win={win} Len={payload_len}"

    flag_children = (
        ProtocolField("tcp.flags.syn", "SYN", "Set (1)" if (flags & TCP_SYN) else "Not set (0)",
                      bool(flags & TCP_SYN), offset + 13, 1, "Initiates a new TCP connection."),
        ProtocolField("tcp.flags.ack", "ACK", "Set (1)" if (flags & TCP_ACK) else "Not set (0)",
                      bool(flags & TCP_ACK), offset + 13, 1, "Acknowledges received TCP bytes."),
        ProtocolField("tcp.flags.psh", "PSH", "Set (1)" if (flags & TCP_PSH) else "Not set (0)",
                      bool(flags & TCP_PSH), offset + 13, 1, "Push buffered data immediately to the application."),
        ProtocolField("tcp.flags.fin", "FIN", "Set (1)" if (flags & TCP_FIN) else "Not set (0)",
                      bool(flags & TCP_FIN), offset + 13, 1, "Gracefully closes the sender's side of the connection."),
        ProtocolField("tcp.flags.reset", "RST", "Set (1)" if (flags & TCP_RST) else "Not set (0)",
                      bool(flags & TCP_RST), offset + 13, 1, "Abruptly aborts/refuses the TCP connection."),
        ProtocolField("tcp.flags.urg", "URG", "Set (1)" if (flags & TCP_URG) else "Not set (0)",
                      bool(flags & TCP_URG), offset + 13, 1, "Marks urgent pointer field as valid."),
    )

    fields = [
        ProtocolField("tcp.srcport", "Source Port", str(src_port), src_port, offset, 2,
                      "Sending application's TCP port number."),
        ProtocolField("tcp.dstport", "Destination Port", str(dst_port), dst_port, offset + 2, 2,
                      "Receiving service's TCP port number."),
        ProtocolField("tcp.seq", "Sequence Number", str(seq), seq, offset + 4, 4,
                      "Byte offset of this segment in the TCP stream."),
        ProtocolField("tcp.ack", "Acknowledgment Number", str(ack), ack, offset + 8, 4,
                      "Next sequence number the receiver expects."),
        ProtocolField("tcp.hdr_len", "Header Length", f"{hdr_len} bytes", hdr_len, offset + 12, 1,
                      "TCP header size including any options."),
        ProtocolField("tcp.flags", "Flags", f"0x{flags:02x} ({flag_str})", flags, offset + 13, 1,
                      "TCP control flags.", children=flag_children),
        ProtocolField("tcp.window_size", "Window Size", f"{win} bytes", win, offset + 14, 2,
                      "Receiver's available buffer space (0 = receiver stalled / Zero Window)."),
        ProtocolField("tcp.checksum", "Checksum", f"0x{checksum:04x}", checksum, offset + 16, 2,
                      "TCP header + payload integrity checksum."),
        ProtocolField("tcp.len", "TCP Segment Payload Len", f"{payload_len} bytes", payload_len,
                      payload_off, payload_len, "Application data bytes carried in this TCP segment."),
    ]

    # Parse common TCP options (MSS, Window Scale)
    opt_pos = offset + 20
    opt_end = offset + hdr_len
    while opt_pos < opt_end:
        kind = raw[opt_pos]
        if kind == 0:
            break
        if kind == 1:
            opt_pos += 1
            continue
        if opt_pos + 1 >= opt_end:
            break
        olen = raw[opt_pos + 1]
        if olen < 2 or opt_pos + olen > opt_end:
            break
        if kind == 2 and olen == 4:
            mss = struct.unpack_from("!H", raw, opt_pos + 2)[0]
            fields.append(
                ProtocolField("tcp.options.mss", "Max Segment Size (MSS)", f"{mss} bytes", mss,
                              opt_pos, 4, "Largest TCP payload segment the sender can receive.")
            )
        elif kind == 3 and olen == 3:
            ws = raw[opt_pos + 2]
            fields.append(
                ProtocolField("tcp.options.wscale", "Window Scale", f"Shift {ws} (x{1 << ws})", ws,
                              opt_pos, 3, "Multiplier applied to TCP window size for high-speed links.")
            )
        opt_pos += olen

    layer = ProtocolLayer(
        name="tcp",
        display_name="Transmission Control Protocol (TCP)",
        summary=f"Src Port: {src_port}, Dst Port: {dst_port}, [{flag_str}], Seq: {seq}, Len: {payload_len}",
        byte_offset=offset,
        byte_length=hdr_len,
        fields=tuple(fields),
    )
    meta = {
        "tcp.srcport": src_port,
        "tcp.dstport": dst_port,
        "tcp.len": payload_len,
        "tcp.window_size": win,
    }
    return layer, payload_off, src_port, dst_port, flags, seq, ack, win, payload_len, info, meta


def dissect_udp(
    raw: bytes, offset: int, end: int
) -> tuple[Optional[ProtocolLayer], int, int, int, int, str, dict[str, Any]]:
    """Dissect UDP header.

    Returns `(layer, payload_off, src_port, dst_port, payload_len, info, meta)`.
    """
    if end - offset < 8:
        return None, end, -1, -1, 0, "Malformed UDP", {}
    src_port, dst_port, udp_len, checksum = struct.unpack_from("!HHHH", raw, offset)
    payload_off = offset + 8
    payload_len = max(0, min(end - payload_off, udp_len - 8)) if udp_len >= 8 else max(0, end - payload_off)
    info = f"{src_port} -> {dst_port} Len={payload_len}"
    fields = (
        ProtocolField("udp.srcport", "Source Port", str(src_port), src_port, offset, 2,
                      "Sending application's UDP port."),
        ProtocolField("udp.dstport", "Destination Port", str(dst_port), dst_port, offset + 2, 2,
                      "Receiving service's UDP port."),
        ProtocolField("udp.length", "Length", f"{udp_len} bytes", udp_len, offset + 4, 2,
                      "Total UDP header + payload length."),
        ProtocolField("udp.checksum", "Checksum", f"0x{checksum:04x}", checksum, offset + 6, 2,
                      "UDP integrity checksum."),
    )
    layer = ProtocolLayer(
        name="udp",
        display_name="User Datagram Protocol (UDP)",
        summary=f"Src Port: {src_port}, Dst Port: {dst_port}, Len: {payload_len}",
        byte_offset=offset,
        byte_length=8,
        fields=fields,
    )
    meta = {
        "udp.srcport": src_port,
        "udp.dstport": dst_port,
        "udp.length": udp_len,
    }
    return layer, payload_off, src_port, dst_port, payload_len, info, meta
