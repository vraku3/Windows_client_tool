"""Exporters: PCAPNG (with comments), PCAP, CSV, JSON, Text Summary, Stream, and HTTP Objects."""
from __future__ import annotations

import base64
import csv
from datetime import datetime
import gzip
import html
import json
from pathlib import Path
import re
from typing import Iterable, Optional

from modules.packet_analyzer.analysis.stats import (
    compute_conversations,
    compute_packet_size_distribution,
    compute_process_stats,
    compute_protocol_hierarchy,
    compute_service_response_times,
)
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
import logging

logger = logging.getLogger(__name__)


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


def anonymize_llm_text(text: str) -> str:
    """Mask private LAN IPv4 addresses, MAC addresses, and Authorization/Cookie headers for privacy."""
    ip_map: dict[str, str] = {}

    def _sub_ip(m: re.Match) -> str:
        ip = m.group(0)
        if ip not in ip_map:
            ip_map[ip] = f"LAN_HOST_{len(ip_map) + 1}"
        return ip_map[ip]

    # Mask RFC1918 private IPv4s (192.168.x.x, 10.x.x.x, 172.16-31.x.x)
    text = re.sub(
        r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
        _sub_ip,
        text,
    )
    # Mask MAC addresses (preserve 3-byte OUI vendor prefix, redact device suffix)
    text = re.sub(
        r"\b([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}):[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\b",
        r"\1:XX:XX:XX",
        text,
    )
    # Redact HTTP Authorization & Cookie values
    text = re.sub(r"(?i)(Authorization\s*:\s*)([^\r\n]+)", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)(Cookie\s*:\s*)([^\r\n]+)", r"\1[REDACTED]", text)
    return text


def _local_windows_network_context() -> str:
    """Collect a zero-subprocess local PC network snapshot (hostname + local IPv4s)."""
    try:
        import socket
        host = socket.gethostname()
        ips: list[str] = []
        try:
            import psutil
            for _nic, addrs in psutil.net_if_addrs().items():
                for a in addrs:
                    if getattr(a, "family", None) == socket.AF_INET and not a.address.startswith(("127.", "169.254.")):
                        if a.address not in ips:
                            ips.append(a.address)
        except Exception:
            logger.warning("_local_windows_network_context: import() failed", exc_info=True)
        ip_str = ", ".join(ips[:4]) if ips else "unknown"
        return f"Host `{host}` | Local IPv4(s): `{ip_str}`"
    except Exception:
        logger.warning("_local_windows_network_context: falling back after an error", exc_info=True)
        return ""


def format_capture_summary_for_llm(
    store: PacketStore,
    findings: list[ExpertFinding],
    anonymize: bool = False,
) -> str:
    """Produce a compact executive Markdown digest of the entire capture for LLM triage."""
    n = len(store)
    total_bytes = sum(store.lengths)
    dur = (store.timestamps[-1] - store.first_timestamp) if n >= 2 else 0.0
    errs = sum(1 for f in findings if f.severity == "error")
    warns = sum(1 for f in findings if f.severity == "warning")
    local_ctx = _local_windows_network_context()

    lines = [
        "# Full Windows Capture Executive Summary (For LLM Analysis)",
        "",
        "## Overview",
        f"- **Total Packets**: `{n:,}` | **Total Bytes**: `{total_bytes:,}` ({total_bytes / 1024.0:.1f} KB) | **Duration**: `{dur:.2f}s`",
        f"- **Automated Findings**: `{errs}` Errors, `{warns}` Warnings, `{len(findings)}` Total",
    ]
    if local_ctx:
        lines.append(f"- **Windows PC Context**: {local_ctx}")

    if findings:
        lines.extend(["", "## Detected Findings (Top 15)"])
        for f in findings[:15]:
            lines.append(
                f"- **[{f.severity.upper()} | {f.category}] {f.title}** ({len(f.packet_numbers)} frames, filter `{f.filter_expr}`): {f.what_happened}"
            )

    procs = compute_process_stats(store)
    if procs:
        lines.extend(["", "## Top Windows Processes by Bandwidth"])
        for p in procs[:10]:
            lines.append(
                f"- `{p.process_name}` (PID {p.pids}): `{p.packets:,}` pkts, `{p.bytes:,}` B ({p.pct_bytes:.1f}%), `{p.streams}` streams, `{p.errors}` errors"
            )

    protos = compute_protocol_hierarchy(store)
    if protos:
        lines.extend(["", "## Protocol Breakdown"])
        for pr in protos[:10]:
            lines.append(f"- `{pr.protocol}`: `{pr.packets:,}` pkts ({pr.pct_packets:.1f}%), `{pr.bytes:,}` B ({pr.pct_bytes:.1f}%)")

    srt = compute_service_response_times(store)
    if srt:
        lines.extend(["", "## Service Response Times (Latency)"])
        for s in srt:
            lines.append(f"- **{s.service}**: {s.count} samples — min `{s.min_ms:.1f}ms`, avg `{s.avg_ms:.1f}ms`, p95 `{s.p95_ms:.1f}ms`, max `{s.max_ms:.1f}ms`")

    convs = compute_conversations(store)
    if convs:
        lines.extend(["", "## Top Conversations"])
        for cv in convs[:8]:
            ep_a = f"{cv.addr_a}:{cv.port_a}" if cv.port_a >= 0 else cv.addr_a
            ep_b = f"{cv.addr_b}:{cv.port_b}" if cv.port_b >= 0 else cv.addr_b
            proc = f" [{cv.process_name}]" if cv.process_name else ""
            lines.append(f"- `{ep_a}` <-> `{ep_b}` ({cv.protocol}{proc}): `{cv.packets}` pkts, `{cv.bytes:,}` B, `{cv.duration_s:.2f}s`")

    lines.extend([
        "",
        "Please review this Windows PC network capture summary, tell me what looks normal vs concerning, and prioritize any troubleshooting steps.",
    ])
    out = "\n".join(lines)
    return anonymize_llm_text(out) if anonymize else out


def export_html_report(path: str | Path, store: PacketStore, findings: list[ExpertFinding]) -> None:
    """Export a standalone, self-contained HTML diagnostic report."""
    n = len(store)
    total_bytes = sum(store.lengths)
    dur = (store.timestamps[-1] - store.first_timestamp) if n >= 2 else 0.0
    errs = sum(1 for f in findings if f.severity == "error")
    warns = sum(1 for f in findings if f.severity == "warning")

    protos = compute_protocol_hierarchy(store)
    procs = compute_process_stats(store)
    sizes = compute_packet_size_distribution(store)
    srt = compute_service_response_times(store)

    def _rows(items: list[tuple]) -> str:
        return "".join(
            "<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in row) + "</tr>"
            for row in items
        )

    findings_html = "".join(
        f"<div class='card sev-{html.escape(f.severity)}'>"
        f"<h3>[{html.escape(f.severity.upper())} | {html.escape(f.category)}] {html.escape(f.title)}</h3>"
        f"<p><b>What happened:</b> {html.escape(f.what_happened)}</p>"
        f"<p><b>Why it matters:</b> {html.escape(f.why_it_matters)}</p>"
        f"<p><b>How to fix:</b> {html.escape(f.how_to_fix)}</p>"
        f"<p class='muted'>Filter: <code>{html.escape(f.filter_expr)}</code> | Frames: {len(f.packet_numbers)}</p>"
        f"</div>"
        for f in findings
    ) or "<p class='muted'>No findings detected.</p>"

    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>WinClientTool Packet Analyzer Report</title>
<style>
body {{ font-family: Segoe UI, system-ui, sans-serif; background:#0d1117; color:#e6edf3; margin:24px; line-height:1.5; }}
h1, h2 {{ color:#58a6ff; }}
.kpis {{ display:flex; gap:14px; flex-wrap:wrap; margin:16px 0; }}
.kpi {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:12px 18px; min-width:160px; }}
.kpi .val {{ font-size:22px; font-weight:700; }}
.card {{ background:#161b22; border:1px solid #30363d; border-left:4px solid #58a6ff; border-radius:8px; padding:12px 16px; margin:10px 0; }}
.sev-error {{ border-left-color:#f85149; }}
.sev-warning {{ border-left-color:#e3b341; }}
.muted {{ color:#9ea7b3; font-size:12px; }}
table {{ border-collapse:collapse; width:100%; background:#161b22; margin:10px 0 22px; }}
th, td {{ border:1px solid #30363d; padding:7px 10px; text-align:left; font-size:13px; }}
th {{ background:#1f242c; color:#e6edf3; }}
code {{ background:#21262d; padding:2px 5px; border-radius:4px; }}
</style></head><body>
<h1>WinClientTool — Packet Analyzer Diagnostic Report</h1>
<p class="muted">Generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
<div class="kpis">
  <div class="kpi"><div class="muted">Packets</div><div class="val">{n:,}</div></div>
  <div class="kpi"><div class="muted">Volume</div><div class="val">{total_bytes / 1024.0:.1f} KB</div></div>
  <div class="kpi"><div class="muted">Duration</div><div class="val">{dur:.2f}s</div></div>
  <div class="kpi"><div class="muted">Errors</div><div class="val" style="color:#f85149;">{errs}</div></div>
  <div class="kpi"><div class="muted">Warnings</div><div class="val" style="color:#e3b341;">{warns}</div></div>
</div>
<h2>Automated Findings ({len(findings)})</h2>
{findings_html}
<h2>Top Windows Processes</h2>
<table><tr><th>Process</th><th>PIDs</th><th>Packets</th><th>Bytes</th><th>% Bytes</th><th>Streams</th><th>Errors</th></tr>
{_rows([(p.process_name, p.pids, p.packets, f"{p.bytes:,}", f"{p.pct_bytes:.1f}%", p.streams, p.errors) for p in procs[:20]])}
</table>
<h2>Protocol Breakdown</h2>
<table><tr><th>Protocol</th><th>Packets</th><th>% Packets</th><th>Bytes</th><th>% Bytes</th></tr>
{_rows([(p.protocol, p.packets, f"{p.pct_packets:.1f}%", f"{p.bytes:,}", f"{p.pct_bytes:.1f}%") for p in protos])}
</table>
<h2>Packet Size Distribution</h2>
<table><tr><th>Size Range</th><th>Packets</th><th>%</th><th>Min</th><th>Avg</th><th>Max</th></tr>
{_rows([(s.label, s.packets, f"{s.pct_packets:.1f}%", s.min_len, f"{s.avg_len:.1f}", s.max_len) for s in sizes])}
</table>
<h2>Service Response Times</h2>
<table><tr><th>Service</th><th>Samples</th><th>Min (ms)</th><th>Avg (ms)</th><th>P95 (ms)</th><th>Max (ms)</th></tr>
{_rows([(s.service, s.count, f"{s.min_ms:.1f}", f"{s.avg_ms:.1f}", f"{s.p95_ms:.1f}", f"{s.max_ms:.1f}") for s in srt])}
</table>
</body></html>"""
    Path(path).write_text(doc, encoding="utf-8")


def format_bytes_as_python(raw: bytes) -> str:
    return "payload = (\n" + "\n".join(
        f'    b"{"".join(f"\\x{b:02x}" for b in raw[i : i + 16])}"' for i in range(0, len(raw), 16)
    ) + "\n)"


def format_bytes_as_c_array(raw: bytes) -> str:
    rows = [
        "    " + ", ".join(f"0x{b:02x}" for b in raw[i : i + 12])
        for i in range(0, len(raw), 12)
    ]
    return f"const unsigned char packet[{len(raw)}] = {{\n" + ",\n".join(rows) + "\n};"


def format_bytes_as_base64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def pretty_format_http_payload(payload: bytes) -> str:
    """Decompress gzip HTTP bodies and pretty-print JSON when possible."""
    sep = payload.find(b"\r\n\r\n")
    if sep == -1:
        return payload.decode("utf-8", errors="replace")
    hdr_text = payload[:sep].decode("latin-1", errors="replace")
    body = payload[sep + 4 :]
    if "content-encoding: gzip" in hdr_text.lower() or body.startswith(b"\x1f\x8b"):
        try:
            body = gzip.decompress(body)
        except Exception:
            logger.debug("pretty_format_http_payload: decompress() failed", exc_info=True)
    body_text = body.decode("utf-8", errors="replace")
    stripped = body_text.strip()
    if stripped.startswith(("{", "[")):
        try:
            body_text = json.dumps(json.loads(stripped), indent=2)
        except Exception:
            logger.debug("pretty_format_http_payload: dumps() failed", exc_info=True)
    return f"{hdr_text}\r\n\r\n{body_text}"


def format_packet_as_repro_command(store: PacketStore, idx: int) -> Optional[str]:
    """Build a runnable CLI reproduction command (curl / Resolve-DnsName / Test-NetConnection)."""
    proto = store.protocols[idx].upper()
    meta = store.app_meta[idx] or {}
    if proto == "HTTP" and "http.request.method" in meta:
        method = meta["http.request.method"]
        host = meta.get("http.host") or store.dsts[idx]
        uri = meta.get("http.request.uri", "/")
        port = store.dst_ports[idx]
        port_part = f":{port}" if port not in (80, -1) and ":" not in host else ""
        return f'curl -i -X {method} "http://{host}{port_part}{uri}"'
    if proto in ("DNS", "MDNS", "LLMNR") and meta.get("dns.qry.name"):
        qname = meta["dns.qry.name"]
        qtype = meta.get("dns.qry.type") or "A"
        srv = store.dsts[idx] if not meta.get("dns.flags.response") else store.srcs[idx]
        return f'Resolve-DnsName -Name "{qname}" -Type {qtype} -Server {srv}'
    if store.ip_protos[idx] == 6 and store.dst_ports[idx] > 0:
        return f"Test-NetConnection -ComputerName {store.dsts[idx]} -Port {store.dst_ports[idx]}"
    return None


def format_filtered_view_for_llm(
    store: PacketStore,
    visible_indices: Iterable[int],
    filter_expr: str = "",
    max_rows: int = 30,
    anonymize: bool = False,
) -> str:
    """Export top `max_rows` currently displayed packets as a compact Markdown table for LLM."""
    idxs = list(visible_indices)
    t0 = store.first_timestamp
    lines = [
        f"# Filtered Packet Slice ({min(len(idxs), max_rows)} of {len(idxs)} displayed)",
        f"- **Active Filter**: `{filter_expr or '(none — all packets)'}`",
        "",
        "| No. | Time (s) | Source | Destination | Proto | Len | Process | Info |",
        "|---:|---:|---|---|---|---:|---|---|",
    ]
    for i in idxs[:max_rows]:
        rel = store.timestamps[i] - t0
        info = store.infos[i].replace("|", "/")[:100]
        lines.append(
            f"| #{i + 1} | {rel:.4f} | {store.srcs[i]} | {store.dsts[i]} | "
            f"{store.protocols[i]} | {store.lengths[i]} | {store.process_names[i] or '-'} | {info} |"
        )
    lines.extend(["", "Please analyze this filtered sequence of packets and explain any anomalies or root causes."])
    out = "\n".join(lines)
    return anonymize_llm_text(out) if anonymize else out


def export_all_http_objects(folder: str | Path, objects: list[ExtractedHttpObject]) -> int:
    """Batch-save all extracted HTTP objects into `folder` with collision-safe filenames."""
    out_dir = Path(folder)
    out_dir.mkdir(parents=True, exist_ok=True)
    saved = 0
    for idx, obj in enumerate(objects, start=1):
        safe_name = re.sub(r'[<>:"/\\|?*]', "_", obj.filename or f"object_{idx}.bin")
        dest = out_dir / f"frame{obj.frame_number}_{safe_name}"
        dest.write_bytes(obj.body)
        saved += 1
    return saved


LLM_PROMPT_PRESETS: dict[str, tuple[str, str]] = {
    "general": (
        "General Triage",
        "Please analyze this Windows network capture data, explain what is happening in plain English, and tell me what to check or fix.",
    ),
    "simple": (
        "Explain Simply (Beginner)",
        "Please explain what is happening here in very simple, beginner-friendly terms without jargon, and tell me if anything is broken.",
    ),
    "gaming": (
        "Gaming Latency & Jitter",
        "Focus on gaming/VoIP performance: identify any packet loss, retransmissions, bufferbloat, NAT/STUN issues, or background Windows apps causing lag spikes, and suggest exact fixes.",
    ),
    "security": (
        "Security & Privacy Audit",
        "Focus on security: flag any suspicious scans, cleartext credentials, legacy TLS, rogue DHCP/ARP, or unexpected outbound connections, and suggest concrete hardening steps.",
    ),
    "firewall": (
        "Windows Firewall / Router Fix",
        "Focus on connectivity blocks: tell me the exact Windows Defender Firewall rule, router port-forward, or DNS change needed to fix the blocked traffic shown here.",
    ),
}


def apply_llm_prompt_preset(markdown_text: str, preset_id: str) -> str:
    """Append or tailor the closing LLM instruction according to the chosen preset."""
    if not preset_id or preset_id == "general":
        return markdown_text
    _, instruction = LLM_PROMPT_PRESETS.get(preset_id, LLM_PROMPT_PRESETS["general"])
    return f"{markdown_text}\n\n---\n**Analysis Focus ({LLM_PROMPT_PRESETS.get(preset_id, ('Custom', ''))[0]}):** {instruction}"


def format_notes_timeline_for_llm(store: PacketStore, anonymize: bool = False) -> str:
    """Export all Marked (★) and Commented (✎) frames as a Markdown incident timeline."""
    indices = sorted(set(store.marked) | set(store.comments.keys()))
    if not indices:
        return "# Packet Incident Timeline\n\n(No marked or commented packets yet.)"
    t0 = store.first_timestamp
    lines = [
        f"# Packet Incident Timeline ({len(indices)} Annotated Frames)",
        "",
        "| Frame | Time (s) | Source -> Destination | Protocol | Process | Note / Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for idx in indices:
        if not (0 <= idx < len(store)):
            continue
        rel = store.timestamps[idx] - t0
        tag = ("★ " if idx in store.marked else "") + (store.comments.get(idx, "") or store.infos[idx][:90])
        proc = store.process_names[idx] or "-"
        lines.append(
            f"| #{idx + 1} | {rel:.4f} | `{store.srcs[idx]} -> {store.dsts[idx]}` | "
            f"{store.protocols[idx]} | `{proc}` | {tag.replace('|', '/')} |"
        )
    text = "\n".join(lines)
    return anonymize_llm_text(text) if anonymize else text


def format_packet_diff_for_llm(
    store: PacketStore, idx_a: int, idx_b: int, anonymize: bool = False
) -> str:
    """Compare two packets side-by-side (summary + field diffs) for LLM root-cause analysis."""
    pkt_a = store.get_record(idx_a)
    pkt_b = store.get_record(idx_b)

    def _flat_fields(idx: int) -> dict[str, str]:
        out: dict[str, str] = {}
        for layer in store.get_layers(idx):
            def _walk(fields: tuple[ProtocolField, ...]) -> None:
                for f in fields:
                    out[f.name] = f.value
                    if f.children:
                        _walk(f.children)
            _walk(layer.fields)
        return out

    fa = _flat_fields(idx_a)
    fb = _flat_fields(idx_b)
    all_keys = sorted(set(fa.keys()) | set(fb.keys()))
    diffs = [(k, fa.get(k, "(absent)"), fb.get(k, "(absent)")) for k in all_keys if fa.get(k) != fb.get(k)]

    lines = [
        f"# Packet Diff Request — Frame #{pkt_a.frame_number} vs Frame #{pkt_b.frame_number}",
        "",
        "## Packets Being Compared",
        f"- **Baseline (A)**: `#{pkt_a.frame_number} {pkt_a.src} -> {pkt_a.dst} [{pkt_a.protocol}] {pkt_a.info}` (Len={pkt_a.length} B)",
        f"- **Target (B)**: `#{pkt_b.frame_number} {pkt_b.src} -> {pkt_b.dst} [{pkt_b.protocol}] {pkt_b.info}` (Len={pkt_b.length} B)",
        f"- **Time Delta (B - A)**: `{pkt_b.timestamp - pkt_a.timestamp:+.6f}s`",
        "",
        f"## Field Differences ({len(diffs)} changed fields)",
        "| Field | Frame A | Frame B |",
        "|---|---|---|",
    ]
    for k, va, vb in diffs[:60]:
        lines.append(f"| `{k}` | `{va.replace('|', '/')}` | `{vb.replace('|', '/')}` |")
    lines.extend([
        "",
        "Please compare Frame A and Frame B, explain the meaningful differences, and tell me why they behaved differently.",
    ])
    out = "\n".join(lines)
    return anonymize_llm_text(out) if anonymize else out
