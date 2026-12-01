"""Exporters: PCAPNG (with comments), PCAP, CSV, JSON, Text Summary, Stream, and HTTP Objects."""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Iterable, Optional

from modules.packet_analyzer.capture.base import RawPacket
from modules.packet_analyzer.capture.pcap_io import write_pcap_file, write_pcapng_file
from modules.packet_analyzer.store.models import ExtractedHttpObject, StreamData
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
