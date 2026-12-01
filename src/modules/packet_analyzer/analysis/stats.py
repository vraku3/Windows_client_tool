"""Statistics Engine: Protocol Hierarchy, Conversations, Endpoints, IO Graph, SRT, Flow Sequence."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import math

from modules.packet_analyzer.store.models import (
    EXPERT_MASK_ERROR,
    EXPERT_MASK_RETRANS,
)
from modules.packet_analyzer.store.packet_store import PacketStore


@dataclass(frozen=True, slots=True)
class ProtocolStatRow:
    protocol: str
    packets: int
    pct_packets: float
    bytes: int
    pct_bytes: float


@dataclass(frozen=True, slots=True)
class EndpointRow:
    address: str
    resolved_name: str
    packets: int
    bytes: int
    tx_packets: int
    rx_packets: int
    tx_bytes: int
    rx_bytes: int


@dataclass(frozen=True, slots=True)
class ConversationRow:
    protocol: str
    addr_a: str
    port_a: int
    addr_b: str
    port_b: int
    packets: int
    bytes: int
    a_to_b_bytes: int
    b_to_a_bytes: int
    duration_s: float
    stream_id: int
    process_name: str


@dataclass(frozen=True, slots=True)
class IoBucket:
    time_offset_s: float
    packets: int
    bytes: int
    errors: int
    retransmissions: int


@dataclass(frozen=True, slots=True)
class ServiceResponseRow:
    service: str
    count: int
    min_ms: float
    avg_ms: float
    p95_ms: float
    max_ms: float


@dataclass(frozen=True, slots=True)
class FlowStep:
    frame_number: int
    rel_time_s: float
    src: str
    dst: str
    protocol: str
    comment: str


@dataclass(frozen=True, slots=True)
class ProcessStatRow:
    process_name: str
    pids: str
    packets: int
    bytes: int
    pct_bytes: float
    streams: int
    errors: int


@dataclass(frozen=True, slots=True)
class PacketSizeBucket:
    label: str
    packets: int
    pct_packets: float
    min_len: int
    avg_len: float
    max_len: int


@dataclass(frozen=True, slots=True)
class ResolvedAddressRow:
    address: str
    kind: str  # "IPv4 / Host" | "MAC / Hardware"
    resolved_name: str
    source: str  # "Passive DNS / SNI" | "CDN / Cloud Owner" | "OUI Vendor"


@dataclass(frozen=True, slots=True)
class PortUsageRow:
    port: int
    transport: str  # "TCP" | "UDP"
    service: str
    packets: int
    bytes: int
    pct_bytes: float


@dataclass(frozen=True, slots=True)
class CodeBreakdownRow:
    protocol: str  # "DNS" | "HTTP"
    code: str
    meaning: str
    count: int
    pct: float
    filter_expr: str


def compute_protocol_hierarchy(store: PacketStore) -> list[ProtocolStatRow]:
    n = len(store)
    if n == 0:
        return []
    total_bytes = sum(store.lengths) or 1
    counts: dict[str, int] = defaultdict(int)
    byts: dict[str, int] = defaultdict(int)
    for i in range(n):
        p = store.protocols[i]
        counts[p] += 1
        byts[p] += store.lengths[i]
    rows = [
        ProtocolStatRow(
            protocol=p,
            packets=cnt,
            pct_packets=(cnt / n) * 100.0,
            bytes=byts[p],
            pct_bytes=(byts[p] / total_bytes) * 100.0,
        )
        for p, cnt in counts.items()
    ]
    rows.sort(key=lambda r: (-r.packets, -r.bytes, r.protocol))
    return rows


def compute_endpoints(store: PacketStore) -> list[EndpointRow]:
    tx_p: dict[str, int] = defaultdict(int)
    rx_p: dict[str, int] = defaultdict(int)
    tx_b: dict[str, int] = defaultdict(int)
    rx_b: dict[str, int] = defaultdict(int)
    for i in range(len(store)):
        s = store.srcs[i]
        d = store.dsts[i]
        ln = store.lengths[i]
        if s:
            tx_p[s] += 1
            tx_b[s] += ln
        if d:
            rx_p[d] += 1
            rx_b[d] += ln
    addrs = set(tx_p.keys()) | set(rx_p.keys())
    rows = []
    for a in addrs:
        tp, rp = tx_p[a], rx_p[a]
        tb, rb = tx_b[a], rx_b[a]
        name = store.resolver.resolve_ip(a) or store.resolver.resolve_mac_vendor(a) or ""
        rows.append(
            EndpointRow(
                address=a,
                resolved_name=name,
                packets=tp + rp,
                bytes=tb + rb,
                tx_packets=tp,
                rx_packets=rp,
                tx_bytes=tb,
                rx_bytes=rb,
            )
        )
    rows.sort(key=lambda r: (-r.bytes, -r.packets))
    return rows


def compute_conversations(store: PacketStore) -> list[ConversationRow]:
    agg: dict[tuple, list] = {}
    for i in range(len(store)):
        s, d = store.srcs[i], store.dsts[i]
        sp, dp = store.src_ports[i], store.dst_ports[i]
        p = store.protocols[i]
        sid = store.stream_ids[i]
        if (s, sp) <= (d, dp):
            key = (s, sp, d, dp, sid)
            a_to_b = True
        else:
            key = (d, dp, s, sp, sid)
            a_to_b = False

        rec = agg.get(key)
        ts = store.timestamps[i]
        ln = store.lengths[i]
        if rec is None:
            agg[key] = [
                p, 1, ln, ln if a_to_b else 0, 0 if a_to_b else ln, ts, ts, store.process_names[i]
            ]
        else:
            rec[1] += 1
            rec[2] += ln
            if a_to_b:
                rec[3] += ln
            else:
                rec[4] += ln
            if ts < rec[5]:
                rec[5] = ts
            if ts > rec[6]:
                rec[6] = ts
            if not rec[7] and store.process_names[i]:
                rec[7] = store.process_names[i]

    rows = [
        ConversationRow(
            protocol=v[0],
            addr_a=k[0],
            port_a=k[1],
            addr_b=k[2],
            port_b=k[3],
            packets=v[1],
            bytes=v[2],
            a_to_b_bytes=v[3],
            b_to_a_bytes=v[4],
            duration_s=max(0.0, v[6] - v[5]),
            stream_id=k[4],
            process_name=v[7],
        )
        for k, v in agg.items()
    ]
    rows.sort(key=lambda r: (-r.bytes, -r.packets))
    return rows


def compute_io_buckets(store: PacketStore, num_buckets: int = 30) -> list[IoBucket]:
    n = len(store)
    if n == 0:
        return []
    t0 = store.first_timestamp
    t1 = store.timestamps[-1]
    span = max(0.001, t1 - t0)
    buckets_n = max(1, min(num_buckets, n))
    step = span / buckets_n

    pkts = [0] * buckets_n
    byts = [0] * buckets_n
    errs = [0] * buckets_n
    retrs = [0] * buckets_n

    for i in range(n):
        rel = max(0.0, store.timestamps[i] - t0)
        b = min(buckets_n - 1, int(rel / step))
        pkts[b] += 1
        byts[b] += store.lengths[i]
        m = store.expert_masks[i]
        if m & EXPERT_MASK_ERROR:
            errs[b] += 1
        if m & EXPERT_MASK_RETRANS:
            retrs[b] += 1

    return [
        IoBucket(
            time_offset_s=b * step,
            packets=pkts[b],
            bytes=byts[b],
            errors=errs[b],
            retransmissions=retrs[b],
        )
        for b in range(buckets_n)
    ]


def compute_service_response_times(store: PacketStore) -> list[ServiceResponseRow]:
    samples: dict[str, list[float]] = defaultdict(list)
    for i in range(len(store)):
        meta = store.app_meta[i]
        if not meta:
            continue
        if "dns.time" in meta:
            samples["DNS Lookup"].append(float(meta["dns.time"]) * 1000.0)
        if "http.time" in meta:
            samples["HTTP Request"].append(float(meta["http.time"]) * 1000.0)
        if "smb2.time" in meta:
            samples["SMB2 File Share"].append(float(meta["smb2.time"]) * 1000.0)

    rows: list[ServiceResponseRow] = []
    for svc, vals in sorted(samples.items()):
        vals.sort()
        p95_idx = min(len(vals) - 1, int(math.ceil(0.95 * len(vals))) - 1)
        rows.append(
            ServiceResponseRow(
                service=svc,
                count=len(vals),
                min_ms=vals[0],
                avg_ms=sum(vals) / len(vals),
                p95_ms=vals[p95_idx],
                max_ms=vals[-1],
            )
        )
    return rows


def compute_flow_sequence(store: PacketStore, limit: int = 200) -> list[FlowStep]:
    t0 = store.first_timestamp
    out: list[FlowStep] = []
    for i in range(min(len(store), limit)):
        out.append(
            FlowStep(
                frame_number=i + 1,
                rel_time_s=max(0.0, store.timestamps[i] - t0),
                src=store.srcs[i],
                dst=store.dsts[i],
                protocol=store.protocols[i],
                comment=store.infos[i],
            )
        )
    return out


def compute_process_stats(store: PacketStore) -> list[ProcessStatRow]:
    """Group traffic volume, connections, and errors by owning Windows process."""
    n = len(store)
    if n == 0:
        return []
    total_bytes = sum(store.lengths) or 1
    pkts: dict[str, int] = defaultdict(int)
    byts: dict[str, int] = defaultdict(int)
    pids: dict[str, set[int]] = defaultdict(set)
    streams: dict[str, set[int]] = defaultdict(set)
    errs: dict[str, int] = defaultdict(int)

    for i in range(n):
        pname = store.process_names[i] or "(Unattributed / Offline)"
        pkts[pname] += 1
        byts[pname] += store.lengths[i]
        if store.process_pids[i] >= 0:
            pids[pname].add(store.process_pids[i])
        if store.stream_ids[i] >= 0:
            streams[pname].add(store.stream_ids[i])
        if store.expert_masks[i] & EXPERT_MASK_ERROR:
            errs[pname] += 1

    rows = [
        ProcessStatRow(
            process_name=name,
            pids=", ".join(str(p) for p in sorted(pids[name])) if pids[name] else "-",
            packets=pkts[name],
            bytes=byts[name],
            pct_bytes=(byts[name] / total_bytes) * 100.0,
            streams=len(streams[name]),
            errors=errs[name],
        )
        for name in pkts
    ]
    rows.sort(key=lambda r: (-r.bytes, -r.packets, r.process_name))
    return rows


_SIZE_BUCKETS: tuple[tuple[str, int, int], ...] = (
    ("0 - 63 B (Tiny / ACKs)", 0, 63),
    ("64 - 127 B (Small / DNS)", 64, 127),
    ("128 - 255 B", 128, 255),
    ("256 - 511 B", 256, 511),
    ("512 - 1023 B", 512, 1023),
    ("1024 - 1518 B (Full MTU)", 1024, 1518),
    ("> 1518 B (Jumbo / TSO)", 1519, 10**9),
)


def compute_packet_size_distribution(store: PacketStore) -> list[PacketSizeBucket]:
    """Wireshark-style Packet Lengths distribution across standard size buckets."""
    n = len(store)
    if n == 0:
        return []
    out: list[PacketSizeBucket] = []
    for label, lo, hi in _SIZE_BUCKETS:
        vals = [ln for ln in store.lengths if lo <= ln <= hi]
        if vals:
            out.append(
                PacketSizeBucket(
                    label=label,
                    packets=len(vals),
                    pct_packets=(len(vals) / n) * 100.0,
                    min_len=min(vals),
                    avg_len=sum(vals) / len(vals),
                    max_len=max(vals),
                )
            )
        else:
            out.append(PacketSizeBucket(label=label, packets=0, pct_packets=0.0, min_len=0, avg_len=0.0, max_len=0))
    return out


def compute_resolved_addresses(store: PacketStore) -> list[ResolvedAddressRow]:
    """Build directory of all resolved IP->Hostname/CDN and MAC->Vendor entries seen in the capture."""
    seen: dict[str, ResolvedAddressRow] = {}
    for i in range(len(store)):
        for ip in (store.srcs[i], store.dsts[i]):
            if ip and ip not in seen:
                name = store.resolver.resolve_ip(ip)
                if name:
                    seen[ip] = ResolvedAddressRow(
                        address=ip,
                        kind="IP / Host",
                        resolved_name=name,
                        source="Passive DNS / SNI / CDN",
                    )
        meta = store.app_meta[i]
        if meta:
            for mkey in ("eth.src", "eth.dst"):
                mac = str(meta.get(mkey, ""))
                if mac and mac not in seen:
                    vendor = store.resolver.resolve_mac_vendor(mac)
                    if vendor:
                        seen[mac] = ResolvedAddressRow(
                            address=mac,
                            kind="MAC / Hardware",
                            resolved_name=vendor,
                            source="Local OUI Table",
                        )
    rows = list(seen.values())
    rows.sort(key=lambda r: (r.kind, r.resolved_name.lower(), r.address))
    return rows


def compute_port_usage(store: PacketStore) -> list[PortUsageRow]:
    """Rank busiest TCP/UDP service ports with IANA service names."""
    n = len(store)
    if n == 0:
        return []
    total_bytes = sum(store.lengths) or 1
    pkts: dict[tuple[int, str], int] = defaultdict(int)
    byts: dict[tuple[int, str], int] = defaultdict(int)
    for i in range(n):
        ip_p = store.ip_protos[i]
        if ip_p not in (6, 17):
            continue
        sp, dp = store.src_ports[i], store.dst_ports[i]
        if sp < 0 and dp < 0:
            continue
        # Pick the lower (likely server/well-known) port for grouping
        port = min(p for p in (sp, dp) if p >= 0)
        tr = "TCP" if ip_p == 6 else "UDP"
        pkts[(port, tr)] += 1
        byts[(port, tr)] += store.lengths[i]
    rows = [
        PortUsageRow(
            port=port,
            transport=tr,
            service=store.resolver.resolve_port(port) or "-",
            packets=cnt,
            bytes=byts[(port, tr)],
            pct_bytes=(byts[(port, tr)] / total_bytes) * 100.0,
        )
        for (port, tr), cnt in pkts.items()
    ]
    rows.sort(key=lambda r: (-r.bytes, -r.packets, r.port))
    return rows


_DNS_RCODE_LABELS: dict[int, tuple[str, str]] = {
    0: ("NOERROR (0)", "Query succeeded"),
    1: ("FORMERR (1)", "Format error in DNS query"),
    2: ("SERVFAIL (2)", "DNS server failed to complete query"),
    3: ("NXDOMAIN (3)", "Domain name does not exist"),
    4: ("NOTIMP (4)", "Query type not implemented"),
    5: ("REFUSED (5)", "DNS server refused the query"),
}

_HTTP_CODE_MEANINGS: dict[int, str] = {
    200: "OK",
    201: "Created",
    204: "No Content",
    206: "Partial Content",
    301: "Moved Permanently",
    302: "Found (Redirect)",
    304: "Not Modified",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
}


def compute_dns_http_code_breakdown(store: PacketStore) -> list[CodeBreakdownRow]:
    """Summarize DNS RCODEs and HTTP status codes for quick error-rate triage."""
    dns_counts: dict[int, int] = defaultdict(int)
    http_counts: dict[int, int] = defaultdict(int)
    for i in range(len(store)):
        meta = store.app_meta[i]
        if not meta:
            continue
        if store.protocols[i].upper() == "DNS" and meta.get("dns.flags.response"):
            dns_counts[int(meta.get("dns.flags.rcode", 0))] += 1
        elif store.protocols[i].upper() == "HTTP" and "http.response.code" in meta:
            http_counts[int(meta["http.response.code"])] += 1

    rows: list[CodeBreakdownRow] = []
    dns_total = sum(dns_counts.values()) or 1
    for rc, cnt in sorted(dns_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        lbl, meaning = _DNS_RCODE_LABELS.get(rc, (f"RCODE {rc}", "DNS response code"))
        rows.append(
            CodeBreakdownRow(
                protocol="DNS",
                code=lbl,
                meaning=meaning,
                count=cnt,
                pct=(cnt / dns_total) * 100.0,
                filter_expr=f"dns.flags.rcode == {rc}",
            )
        )
    http_total = sum(http_counts.values()) or 1
    for code, cnt in sorted(http_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        meaning = _HTTP_CODE_MEANINGS.get(code, f"{code // 100}xx HTTP response")
        rows.append(
            CodeBreakdownRow(
                protocol="HTTP",
                code=str(code),
                meaning=meaning,
                count=cnt,
                pct=(cnt / http_total) * 100.0,
                filter_expr=f"http.response.code == {code}",
            )
        )
    return rows
