"""Core Qt-free data models for the Packet Analyzer."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


# Bitmask flags stored in PacketStore.expert_masks
EXPERT_MASK_NONE = 0
EXPERT_MASK_ERROR = 1 << 0
EXPERT_MASK_WARNING = 1 << 1
EXPERT_MASK_NOTE = 1 << 2
EXPERT_MASK_CHAT = 1 << 3
EXPERT_MASK_RETRANS = 1 << 4
EXPERT_MASK_DUP_ACK = 1 << 5
EXPERT_MASK_OUT_OF_ORDER = 1 << 6
EXPERT_MASK_ZERO_WINDOW = 1 << 7
EXPERT_MASK_FAST_RETRANS = 1 << 8
EXPERT_MASK_PKTMON_DROP = 1 << 9

# Standard TCP flag bits
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80


@dataclass(slots=True)
class ProtocolField:
    """A single decoded protocol field with exact frame byte offsets."""

    name: str  # e.g. "tcp.flags.syn"
    display_name: str  # e.g. "SYN"
    value: str  # formatted string, e.g. "Set (1)"
    raw_value: Any  # typed value for comparisons
    byte_offset: int
    byte_length: int
    description: str = ""
    children: tuple["ProtocolField", ...] = ()


@dataclass(slots=True)
class ProtocolLayer:
    """A decoded protocol layer (Ethernet, IPv4, TCP, DNS, HTTP, TLS, ...)."""

    name: str  # lowercase protocol id: "eth", "ip", "tcp", "dns", "http", "tls"
    display_name: str  # e.g. "Transmission Control Protocol"
    summary: str  # concise 1-line summary
    byte_offset: int
    byte_length: int
    fields: tuple[ProtocolField, ...] = ()


@dataclass(slots=True)
class FastDissectResult:
    """Compact result produced on ingest for columnar storage."""

    timestamp: float
    length: int
    cap_length: int
    link_type: int
    raw_bytes: bytes
    src: str = ""
    dst: str = ""
    src_port: int = -1
    dst_port: int = -1
    protocol: str = "DATA"
    protocols_stack: str = "frame"
    info: str = ""
    tcp_flags: int = 0
    tcp_seq: int = 0
    tcp_ack: int = 0
    tcp_win: int = 0
    tcp_payload_len: int = 0
    ip_proto: int = 0
    ip_ttl: int = 0
    stream_key: Optional[tuple] = None
    app_meta: Optional[dict[str, Any]] = None
    process_pid: int = -1
    process_name: str = ""
    comment: str = ""
    drop_reason: str = ""


@dataclass(slots=True)
class PacketRecord:
    """On-demand materialized view of one packet from PacketStore."""

    index: int  # 0-based index (display No. = index + 1)
    timestamp: float
    delta_time: float
    length: int
    cap_length: int
    link_type: int
    src: str
    dst: str
    src_port: int
    dst_port: int
    protocol: str
    protocols_stack: str
    info: str
    stream_id: int
    color_rule_idx: int
    tcp_flags: int
    expert_mask: int
    process_pid: int
    process_name: str
    raw_bytes: bytes
    marked: bool = False
    comment: str = ""
    drop_reason: str = ""
    app_meta: dict[str, Any] = field(default_factory=dict)

    @property
    def frame_number(self) -> int:
        return self.index + 1

    @property
    def expert_severity(self) -> str:
        if self.expert_mask & EXPERT_MASK_ERROR:
            return "error"
        if self.expert_mask & EXPERT_MASK_WARNING:
            return "warning"
        if self.expert_mask & EXPERT_MASK_NOTE:
            return "note"
        if self.expert_mask & EXPERT_MASK_CHAT:
            return "chat"
        return ""


@dataclass(slots=True)
class ExpertFinding:
    """Automated network/Windows diagnostic finding with plain-English guidance."""

    finding_id: str
    severity: str  # "error" | "warning" | "note" | "chat"
    category: str  # "TCP" | "DNS" | "HTTP" | "TLS" | "ICMP" | "DHCP/ARP" | "SMB/Windows" | "UDP" | "Security"
    title: str
    what_happened: str
    why_it_matters: str
    how_to_fix: str
    packet_numbers: tuple[int, ...]  # 1-based frame numbers
    filter_expr: str
    stream_id: int = -1


@dataclass(slots=True)
class StreamSegment:
    """One directional payload chunk inside a reassembled conversation."""

    packet_index: int
    frame_number: int
    timestamp: float
    direction: str  # "client_to_server" | "server_to_client"
    payload: bytes
    summary: str = ""


@dataclass(slots=True)
class StreamData:
    """Reassembled TCP, UDP, HTTP, TLS, or DNS conversation."""

    stream_id: int
    protocol: str  # "TCP" | "UDP" | "HTTP" | "TLS" | "DNS"
    client_endpoint: str
    server_endpoint: str
    packet_indices: tuple[int, ...]
    segments: tuple[StreamSegment, ...]
    total_bytes: int
    client_bytes: int
    server_bytes: int
    duration_s: float
    summary: str
    process_name: str = ""


@dataclass(slots=True)
class ExtractedHttpObject:
    """An HTTP response body extracted for Wireshark-style Export Objects."""

    frame_number: int
    stream_id: int
    host: str
    uri: str
    filename: str
    content_type: str
    status_code: int
    size: int
    sha256: str
    body: bytes


@dataclass(frozen=True, slots=True)
class ColorRule:
    """Priority-ordered packet coloring rule with WCAG-AA Dark & Light palettes."""

    name: str
    filter_expr: str
    dark_bg: str
    dark_fg: str
    dark_accent: str
    light_bg: str
    light_fg: str
    light_accent: str
    description: str
    enabled: bool = True
    priority: int = 100
