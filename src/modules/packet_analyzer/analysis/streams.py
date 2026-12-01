"""Stream Reassembly (Follow TCP/UDP/HTTP/TLS/DNS) and Export HTTP Objects."""
from __future__ import annotations

from collections import defaultdict
import hashlib
import posixpath
from typing import Optional

from modules.packet_analyzer.store.models import (
    ExtractedHttpObject,
    StreamData,
    StreamSegment,
)
from modules.packet_analyzer.store.packet_store import PacketStore


def _extract_l4_payload(raw: bytes, link_type: int, ip_proto: int) -> bytes:
    """Slice application payload bytes from a raw frame."""
    off = 0
    if link_type == 1:  # Ethernet
        if len(raw) < 14:
            return b""
        etype = (raw[12] << 8) | raw[13]
        off = 18 if etype == 0x8100 else 14
    elif link_type == 0:
        off = 4

    if off >= len(raw):
        return b""
    ver = (raw[off] >> 4) & 0x0F
    if ver == 4:
        if len(raw) < off + 20:
            return b""
        ihl = (raw[off] & 0x0F) * 4
        total = (raw[off + 2] << 8) | raw[off + 3]
        end = min(len(raw), off + total) if total >= ihl else len(raw)
        l4_off = off + ihl
    elif ver == 6:
        if len(raw) < off + 40:
            return b""
        plen = (raw[off + 4] << 8) | raw[off + 5]
        l4_off = off + 40
        end = min(len(raw), l4_off + plen)
    else:
        return b""

    if ip_proto == 6:  # TCP
        if end - l4_off < 20:
            return b""
        tcp_hl = ((raw[l4_off + 12] >> 4) & 0x0F) * 4
        return raw[l4_off + max(20, tcp_hl) : end]
    if ip_proto == 17:  # UDP
        if end - l4_off < 8:
            return b""
        return raw[l4_off + 8 : end]
    return b""


def build_streams(store: PacketStore) -> list[StreamData]:
    """Build reassembled TCP, UDP, HTTP, TLS, and DNS streams from `PacketStore`."""
    grouped: dict[int, list[int]] = defaultdict(list)
    for i in range(len(store)):
        sid = store.stream_ids[i]
        if sid >= 0:
            grouped[sid].append(i)

    streams: list[StreamData] = []
    for sid, indices in sorted(grouped.items()):
        first = indices[0]
        client_ip = store.srcs[first]
        client_port = store.src_ports[first]
        server_ip = store.dsts[first]
        server_port = store.dst_ports[first]
        client_ep = f"{client_ip}:{client_port}"
        server_ep = f"{server_ip}:{server_port}"

        proto = "TCP" if store.ip_protos[first] == 6 else "UDP"
        # Promote stream protocol label if L7 is seen
        seen_l7 = {store.protocols[i].upper() for i in indices}
        for cand in ("HTTP", "TLS", "SMB2", "SMB", "DNS", "DHCP", "QUIC", "RDP"):
            if cand in seen_l7:
                proto = cand
                break

        segments: list[StreamSegment] = []
        c_bytes = 0
        s_bytes = 0
        proc_name = ""
        summary_hint = ""

        for idx in indices:
            if not proc_name and store.process_names[idx]:
                proc_name = store.process_names[idx]
            direction = (
                "client_to_server"
                if (store.srcs[idx] == client_ip and store.src_ports[idx] == client_port)
                else "server_to_client"
            )
            payload = _extract_l4_payload(store.raw_frames[idx], store.link_types[idx], store.ip_protos[idx])
            if direction == "client_to_server":
                c_bytes += len(payload)
            else:
                s_bytes += len(payload)

            meta = store.app_meta[idx] or {}
            if not summary_hint:
                if "tls.handshake.sni" in meta:
                    summary_hint = f"HTTPS SNI: {meta['tls.handshake.sni']}"
                elif "http.request.method" in meta:
                    summary_hint = f"{meta['http.request.method']} {meta.get('http.host', '')}{meta.get('http.request.uri', '')}"
                elif "dns.qry.name" in meta:
                    summary_hint = f"DNS: {meta['dns.qry.name']}"

            if payload or proto in ("DNS", "TLS"):
                segments.append(
                    StreamSegment(
                        packet_index=idx,
                        frame_number=idx + 1,
                        timestamp=store.timestamps[idx],
                        direction=direction,
                        payload=payload,
                        summary=store.infos[idx],
                    )
                )

        t0 = store.timestamps[indices[0]]
        t1 = store.timestamps[indices[-1]]
        streams.append(
            StreamData(
                stream_id=sid,
                protocol=proto,
                client_endpoint=client_ep,
                server_endpoint=server_ep,
                packet_indices=tuple(indices),
                segments=tuple(segments),
                total_bytes=c_bytes + s_bytes,
                client_bytes=c_bytes,
                server_bytes=s_bytes,
                duration_s=max(0.0, t1 - t0),
                summary=summary_hint or store.infos[first][:90],
                process_name=proc_name,
            )
        )
    return streams


def get_stream_by_id(store: PacketStore, stream_id: int) -> Optional[StreamData]:
    for s in build_streams(store):
        if s.stream_id == stream_id:
            return s
    return None


def extract_http_objects(store: PacketStore) -> list[ExtractedHttpObject]:
    """Extract reconstructed HTTP response payloads (Wireshark File -> Export Objects -> HTTP)."""
    objects: list[ExtractedHttpObject] = []
    last_req: dict[int, tuple[str, str]] = {}  # stream_id -> (host, uri)

    for i in range(len(store)):
        if store.protocols[i].upper() != "HTTP":
            continue
        meta = store.app_meta[i] or {}
        sid = store.stream_ids[i]
        if "http.request.method" in meta:
            last_req[sid] = (str(meta.get("http.host", store.dsts[i])), str(meta.get("http.request.uri", "/")))
            continue
        if "http.response.code" in meta:
            payload = _extract_l4_payload(store.raw_frames[i], store.link_types[i], store.ip_protos[i])
            sep = payload.find(b"\r\n\r\n")
            if sep == -1:
                continue
            body = payload[sep + 4 :]
            if not body:
                continue
            host, uri = last_req.get(sid, (store.srcs[i], "/"))
            base_name = posixpath.basename(uri.split("?")[0]) or "index.html"
            ctype = str(meta.get("http.content_type", "application/octet-stream")).split(";")[0].strip()
            objects.append(
                ExtractedHttpObject(
                    frame_number=i + 1,
                    stream_id=sid,
                    host=host,
                    uri=uri,
                    filename=base_name,
                    content_type=ctype,
                    status_code=int(meta["http.response.code"]),
                    size=len(body),
                    sha256=hashlib.sha256(body).hexdigest(),
                    body=body,
                )
            )
    return objects


def format_hex_dump(data: bytes, max_bytes: int = 8192) -> str:
    """Format raw bytes as a classic 16-byte-per-row hex + ASCII dump."""
    view = data[:max_bytes]
    lines: list[str] = []
    for off in range(0, len(view), 16):
        chunk = view[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        asc_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{off:04x}  {hex_part}  {asc_part}")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} more bytes truncated)")
    return "\n".join(lines)
