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


_VERBOSE_LAYERS = frozenset({"dns", "mdns", "llmnr", "nbns", "http", "tls", "dhcp", "arp", "icmp", "icmpv6", "smb2", "quic", "ssdp"})


def _append_field_lines(
    lines: list[str],
    fields: tuple[ProtocolField, ...],
    include_desc: bool = False,
    indent: int = 0,
) -> None:
    pad = " " * indent
    for f in fields:
        desc = f" — {f.description}" if (include_desc and f.description) else ""
        lines.append(f"{pad}- `{f.name}` ({f.display_name}): `{f.value}`{desc}")
        if f.children:
            _append_field_lines(lines, f.children, include_desc=include_desc, indent=indent + 2)


def _collect_conversation_context(
    store: PacketStore, idx: int, before: int = 5, after: int = 2
) -> list[int]:
    """Return nearby packet indices from the same stream or same IP pair."""
    sid = store.stream_ids[idx]
    pair = {store.srcs[idx], store.dsts[idx]}
    n = len(store)

    prev_idxs: list[int] = []
    for i in range(idx - 1, -1, -1):
        if (sid >= 0 and store.stream_ids[i] == sid) or (
            sid < 0 and {store.srcs[i], store.dsts[i]} == pair
        ):
            prev_idxs.append(i)
            if len(prev_idxs) >= before:
                break
    prev_idxs.reverse()

    next_idxs: list[int] = []
    for i in range(idx + 1, n):
        if (sid >= 0 and store.stream_ids[i] == sid) or (
            sid < 0 and {store.srcs[i], store.dsts[i]} == pair
        ):
            next_idxs.append(i)
            if len(next_idxs) >= after:
                break

    return prev_idxs + [idx] + next_idxs


def format_packet_for_llm(
    store: PacketStore,
    idx: int,
    findings: Optional[Iterable[ExpertFinding]] = None,
) -> str:
    """Format a complete packet (metadata, resolved vendors/services, conversation context,
    plain-English summary, findings, compact protocol tree, and Hex+ASCII dump) as structured
    Markdown ready to paste into an LLM for analysis.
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

    # Resolve MAC hardware vendors & port service names
    meta = pkt.app_meta or {}
    src_mac = str(meta.get("eth.src", ""))
    dst_mac = str(meta.get("eth.dst", ""))
    src_vendor = store.resolver.resolve_mac_vendor(src_mac) if src_mac else None
    dst_vendor = store.resolver.resolve_mac_vendor(dst_mac) if dst_mac else None
    src_svc = store.resolver.resolve_port(pkt.src_port) if pkt.src_port >= 0 else None
    dst_svc = store.resolver.resolve_port(pkt.dst_port) if pkt.dst_port >= 0 else None

    lines: list[str] = [
        f"# Packet Analysis Request — Frame #{pkt.frame_number}",
        "",
        "## Summary",
        f"- **Line**: `#{pkt.frame_number} {pkt.src} -> {pkt.dst} [{pkt.protocol}] {pkt.info}`",
        f"- **Time**: `{rel_t:.6f}s` relative (`{wall_t}`)",
        f"- **Endpoints**: `{src_str}` -> `{dst_str}`",
    ]
    if pkt.src_port >= 0 or pkt.dst_port >= 0:
        sp_txt = f"{pkt.src_port} ({src_svc})" if src_svc else str(pkt.src_port)
        dp_txt = f"{pkt.dst_port} ({dst_svc})" if dst_svc else str(pkt.dst_port)
        lines.append(f"- **Ports / Services**: `{sp_txt}` -> `{dp_txt}`")
    if src_mac or dst_mac:
        sm_txt = f"{src_mac} ({src_vendor})" if src_vendor else src_mac
        dm_txt = f"{dst_mac} ({dst_vendor})" if dst_vendor else dst_mac
        lines.append(f"- **Hardware (MAC / Vendor)**: `{sm_txt}` -> `{dm_txt}`")
    lines.append(
        f"- **Protocol Stack**: `{pkt.protocols_stack}` (Length: `{pkt.length}` B, Stream: `{pkt.stream_id if pkt.stream_id >= 0 else 'N/A'}`)"
    )
    if pkt.process_name:
        lines.append(f"- **Windows Process**: `{pkt.process_name}` (PID `{pkt.process_pid}`)")
    if pkt.drop_reason:
        lines.append(f"- **Windows PktMon Drop Reason**: `{pkt.drop_reason}`")
    if pkt.comment:
        lines.append(f"- **User Note**: {pkt.comment}")

    lines.extend([
        "",
        "## Plain-English Interpretation",
        f"**{headline}** — {detail}",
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

    # Conversation context (nearby packets in same stream or IP pair)
    ctx_idxs = _collect_conversation_context(store, idx)
    if len(ctx_idxs) > 1:
        lines.extend(["", "## Conversation Context (Surrounding Packets)", "```text"])
        t0 = store.first_timestamp
        for ci in ctx_idxs:
            marker = ">>>" if ci == idx else "   "
            ct = store.timestamps[ci] - t0
            lines.append(
                f"{marker} #{ci + 1:<5} +{ct:8.4f}s  {store.srcs[ci]} -> {store.dsts[ci]}  "
                f"[{store.protocols[ci]}] {store.infos[ci]}"
            )
        lines.append("```")

    lines.extend(["", "## Decoded Protocol Layers & Fields"])
    for layer in layers:
        lines.append(f"### {layer.display_name} (`{layer.name}`, offset {layer.byte_offset}, {layer.byte_length} B) — {layer.summary}")
        if layer.fields:
            _append_field_lines(
                lines,
                layer.fields,
                include_desc=(layer.name in _VERBOSE_LAYERS),
                indent=0,
            )

    lines.extend([
        "",
        "## Raw Packet Bytes (Hex + ASCII)",
        "```text",
        format_hex_dump(pkt.raw_bytes, max_bytes=16384),
        "```",
        "",
        "Please analyze this captured Windows network packet (and its surrounding conversation context), explain what is happening, whether it indicates a problem, and what I should check or fix.",
    ])
    return "\n".join(lines)


def format_finding_for_llm(finding: ExpertFinding, store: PacketStore) -> str:
    """Format an ExpertFinding plus sample affected frames as Markdown for LLM diagnosis."""
    lines = [
        f"# Network Finding Analysis Request — [{finding.severity.upper()} | {finding.category}] {finding.title}",
        "",
        "## Automated Diagnosis Summary",
        f"- **What happened**: {finding.what_happened}",
        f"- **Why it matters**: {finding.why_it_matters}",
        f"- **Initial suggested fix**: {finding.how_to_fix}",
        f"- **Display Filter**: `{finding.filter_expr}`",
        f"- **Affected Frames ({len(finding.packet_numbers)} total)**: {', '.join(f'#{n}' for n in finding.packet_numbers[:15])}",
        "",
        "## Sample Affected Packets",
        "```text",
    ]
    t0 = store.first_timestamp
    for fn in finding.packet_numbers[:10]:
        idx = fn - 1
        if 0 <= idx < len(store):
            ct = store.timestamps[idx] - t0
            proc = f" [{store.process_names[idx]}]" if store.process_names[idx] else ""
            lines.append(
                f"#{fn:<5} +{ct:8.4f}s  {store.srcs[idx]} -> {store.dsts[idx]}  "
                f"[{store.protocols[idx]}]{proc} {store.infos[idx]}"
            )
    lines.extend([
        "```",
        "",
        "Please analyze this network finding from a Windows 10/11 PC capture, confirm whether it is a real issue or benign behavior, and give me concrete step-by-step troubleshooting advice.",
    ])
    return "\n".join(lines)


def format_stream_for_llm(stream: StreamData, store: Optional[PacketStore] = None) -> str:
    """Format a reassembled Follow Stream conversation as Markdown for LLM diagnosis."""
    lines = [
        f"# Network Stream Analysis Request — Stream #{stream.stream_id} ({stream.protocol})",
        "",
        "## Stream Summary",
        f"- **Endpoints**: `{stream.client_endpoint}` <-> `{stream.server_endpoint}`",
        f"- **Packets**: `{len(stream.packet_indices)}` | **Bytes**: `{stream.total_bytes:,}` (Client: `{stream.client_bytes:,}`, Server: `{stream.server_bytes:,}`) | **Duration**: `{stream.duration_s:.3f}s`",
    ]
    if stream.process_name:
        lines.append(f"- **Windows Process**: `{stream.process_name}`")
    if stream.summary:
        lines.append(f"- **Summary**: {stream.summary}")

    lines.extend(["", "## Reassembled Conversation Turns", "```text"])
    char_budget = 12_000
    used = 0
    for seg in stream.segments:
        arrow = ">>> CLIENT -> SERVER" if seg.direction == "client_to_server" else "<<< SERVER -> CLIENT"
        hdr = f"\n[{arrow} | Frame #{seg.frame_number} | {len(seg.payload)} B]"
        if seg.payload:
            # Printable ratio check: use hex snippet if binary/encrypted
            printable = sum(1 for b in seg.payload[:256] if 32 <= b <= 126 or b in (9, 10, 13))
            if printable / max(1, min(len(seg.payload), 256)) >= 0.7:
                body = seg.payload.decode("utf-8", errors="replace")[:2000]
            else:
                body = f"(Encrypted/Binary payload, first 64 bytes)\n{format_hex_dump(seg.payload, max_bytes=64)}"
        else:
            body = seg.summary
        block = f"{hdr}\n{body}"
        if used + len(block) > char_budget:
            lines.append("\n... (remaining turns truncated for LLM context size)")
            break
        lines.append(block)
        used += len(block)

    lines.extend([
        "```",
        "",
        "Please analyze this network stream, explain what the client and server are doing, highlight any errors/latency/security issues, and advise what to check or fix.",
    ])
    return "\n".join(lines)
