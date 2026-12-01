"""Exporters: PCAPNG (with comments), PCAP, CSV, JSON, Text Summary, Stream, and HTTP Objects."""
from __future__ import annotations

import csv
from datetime import datetime
import json
from pathlib import Path
from typing import Iterable, Optional

from modules.packet_analyzer.analysis.streams import format_hex_dump
from modules.packet_analyzer.capture.base import RawPacket
from modules.packet_analyzer.capture.pcap_io import write_pcap_file, write_pcapng_file
from modules.packet_analyzer.dissect.plain_english import explain_packet
from modules.packet_analyzer.store.models import (
    ExpertFinding,
    ExtractedHttpObject,
    ProtocolField,
    StreamData,
)
from modules.packet_analyzer.store.packet_store import PacketStore


def _iter_indices(store: PacketStore, indices: Optional[Iterable[int]]) -> list[int]:
    if indices is None:
        return list(range(len(store)))
    return [i for i in indices if 0 <= i < len(store)]


def export_pcapng(path: str | Path, store: PacketStore, indices: Optional[Iterable[int]] = None) -> int:
    idxs = _iter_indices(store, indices)
    link_type = store.link_types[idxs[0]] if idxs else 1
    raws = [
        RawPacket(
            timestamp=store.timestamps[i],
            raw_bytes=store.raw_frames[i],
            orig_length=store.lengths[i],
            link_type=store.link_types[i],
            comment=store.comments.get(i, ""),
            drop_reason=store.drop_reasons.get(i, ""),
        )
        for i in idxs
    ]
    write_pcapng_file(path, raws, link_type=link_type)
    return len(raws)


def export_pcap(path: str | Path, store: PacketStore, indices: Optional[Iterable[int]] = None) -> int:
    idxs = _iter_indices(store, indices)
    link_type = store.link_types[idxs[0]] if idxs else 1
    raws = [
        RawPacket(
            timestamp=store.timestamps[i],
            raw_bytes=store.raw_frames[i],
            orig_length=store.lengths[i],
            link_type=store.link_types[i],
        )
        for i in idxs
    ]
    write_pcap_file(path, raws, link_type=link_type)
    return len(raws)


def export_csv(path: str | Path, store: PacketStore, indices: Optional[Iterable[int]] = None) -> int:
    idxs = _iter_indices(store, indices)
    t0 = store.first_timestamp
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["No.", "Time", "Source", "Destination", "Protocol", "Length", "Process", "Info", "Comment"])
        for i in idxs:
            writer.writerow([
                i + 1,
                f"{store.timestamps[i] - t0:.6f}",
                store.srcs[i],
                store.dsts[i],
                store.protocols[i],
                store.lengths[i],
                store.process_names[i],
                store.infos[i],
                store.comments.get(i, "") or store.drop_reasons.get(i, ""),
            ])
    return len(idxs)


def export_json(path: str | Path, store: PacketStore, indices: Optional[Iterable[int]] = None) -> int:
    idxs = _iter_indices(store, indices)
    t0 = store.first_timestamp
    rows = [
        {
            "frame_number": i + 1,
            "timestamp": store.timestamps[i],
            "time_relative": round(store.timestamps[i] - t0, 6),
            "source": store.srcs[i],
            "destination": store.dsts[i],
            "src_port": store.src_ports[i],
            "dst_port": store.dst_ports[i],
            "protocol": store.protocols[i],
            "length": store.lengths[i],
            "process_name": store.process_names[i],
            "process_pid": store.process_pids[i],
            "info": store.infos[i],
            "marked": i in store.marked,
            "comment": store.comments.get(i, ""),
            "drop_reason": store.drop_reasons.get(i, ""),
        }
        for i in idxs
    ]
    Path(path).write_text(json.dumps(rows, indent=2), encoding="utf-8")
    return len(rows)


def export_text(path: str | Path, store: PacketStore, indices: Optional[Iterable[int]] = None) -> int:
    idxs = _iter_indices(store, indices)
    t0 = store.first_timestamp
    lines = [
        f"{'No.':>6}  {'Time':>10}  {'Source':<22}  {'Destination':<22}  {'Proto':<8}  {'Len':>5}  Info"
    ]
    lines.append("-" * 110)
    for i in idxs:
        lines.append(
            f"{i + 1:>6}  {store.timestamps[i] - t0:>10.6f}  {store.srcs[i]:<22}  "
            f"{store.dsts[i]:<22}  {store.protocols[i]:<8}  {store.lengths[i]:>5}  {store.infos[i]}"
        )
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(idxs)


def export_stream_text(path: str | Path, stream: StreamData) -> None:
    lines = [
        f"Stream #{stream.stream_id} ({stream.protocol}): {stream.client_endpoint} <-> {stream.server_endpoint}",
        f"Total Bytes: {stream.total_bytes} (Client: {stream.client_bytes}, Server: {stream.server_bytes}), Duration: {stream.duration_s:.3f}s",
        "=" * 80,
    ]
    for seg in stream.segments:
        arrow = ">>> CLIENT -> SERVER" if seg.direction == "client_to_server" else "<<< SERVER -> CLIENT"
        lines.append(f"\n[{arrow} | Frame #{seg.frame_number} | {len(seg.payload)} bytes]")
        if seg.payload:
            lines.append(seg.payload.decode("utf-8", errors="replace"))
        else:
            lines.append(seg.summary)
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def export_http_object(path: str | Path, obj: ExtractedHttpObject) -> None:
    Path(path).write_bytes(obj.body)


def _append_field_lines(lines: list[str], fields: tuple[ProtocolField, ...], indent: int = 2) -> None:
    pad = " " * indent
    for f in fields:
        desc = f" — {f.description}" if f.description else ""
        lines.append(f"{pad}- **{f.display_name}** (`{f.name}`): `{f.value}`{desc}")
        if f.children:
            _append_field_lines(lines, f.children, indent=indent + 2)


def format_packet_for_llm(
    store: PacketStore,
    idx: int,
    findings: Optional[Iterable[ExpertFinding]] = None,
) -> str:
    """Format a complete packet (metadata, plain-English summary, findings, full protocol tree,
    and Hex+ASCII dump) as structured Markdown ready to paste into an LLM for analysis.
    """
    pkt = store.get_record(idx)
    layers = store.get_layers(idx)
    headline, detail = explain_packet(pkt, resolver=store.resolver)
    rel_t = pkt.timestamp - store.first_timestamp
    try:
        wall_t = datetime.fromtimestamp(pkt.timestamp).strftime("%Y-%m-%d %H:%M:%S.%f")
    except (OSError, ValueError):
        wall_t = f"{pkt.timestamp:.6f}"

    src_name = store.resolver.resolve_ip(pkt.src) or ""
    dst_name = store.resolver.resolve_ip(pkt.dst) or ""
    src_str = f"{pkt.src} ({src_name})" if src_name else pkt.src
    dst_str = f"{pkt.dst} ({dst_name})" if dst_name else pkt.dst

    lines: list[str] = [
        f"# Packet Analysis Request — Frame #{pkt.frame_number}",
        "",
        "## Summary",
        f"- **Line**: `#{pkt.frame_number} {pkt.src} -> {pkt.dst} [{pkt.protocol}] {pkt.info}`",
        f"- **Time**: `{rel_t:.6f}s` relative (`{wall_t}`)",
        f"- **Source -> Destination**: `{src_str}` -> `{dst_str}`",
        f"- **Protocol Stack**: `{pkt.protocols_stack}` (Length: `{pkt.length}` bytes, Stream: `{pkt.stream_id if pkt.stream_id >= 0 else 'N/A'}`)",
    ]
    if pkt.process_name:
        lines.append(f"- **Windows Process**: `{pkt.process_name}` (PID `{pkt.process_pid}`)")
    if pkt.drop_reason:
        lines.append(f"- **Windows PktMon Drop Reason**: `{pkt.drop_reason}`")
    if pkt.comment:
        lines.append(f"- **User Note**: {pkt.comment}")

    lines.extend([
        "",
        "## Plain-English Interpretation",
        f"**{headline}**",
        detail,
    ])

    if findings:
        matched = [f for f in findings if pkt.frame_number in f.packet_numbers]
        if matched:
            lines.extend(["", "## Automated Findings Triggered on This Frame"])
            for f in matched:
                lines.append(f"- **[{f.severity.upper()} | {f.category}] {f.title}**")
                lines.append(f"  - *What happened*: {f.what_happened}")
                lines.append(f"  - *Why it matters*: {f.why_it_matters}")
                lines.append(f"  - *Suggested fix*: {f.how_to_fix}")

    lines.extend(["", "## Decoded Protocol Layers & Fields"])
    for layer in layers:
        lines.append(f"### {layer.display_name} (`{layer.name}`, offset {layer.byte_offset}, {layer.byte_length} bytes)")
        lines.append(f"*{layer.summary}*")
        if layer.fields:
            _append_field_lines(lines, layer.fields, indent=0)
        lines.append("")

    lines.extend([
        "## Raw Packet Bytes (Hex + ASCII)",
        "```text",
        format_hex_dump(pkt.raw_bytes, max_bytes=16384),
        "```",
        "",
        "Please analyze this captured Windows network packet, explain what is happening, whether it indicates a problem, and what I should check or fix.",
    ])
    return "\n".join(lines)
