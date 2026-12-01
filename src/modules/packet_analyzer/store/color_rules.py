"""Priority-ordered WCAG-AA Dark & Light packet coloring rules."""
from __future__ import annotations

from modules.packet_analyzer.store.models import (
    ColorRule,
    EXPERT_MASK_DUP_ACK,
    EXPERT_MASK_ERROR,
    EXPERT_MASK_OUT_OF_ORDER,
    EXPERT_MASK_PKTMON_DROP,
    EXPERT_MASK_RETRANS,
    EXPERT_MASK_ZERO_WINDOW,
    TCP_FIN,
    TCP_RST,
    TCP_SYN,
)

DEFAULT_COLOR_RULES: tuple[ColorRule, ...] = (
    ColorRule(
        name="Bad TCP / Critical Errors",
        filter_expr="errors || tcp.analysis.retransmission || tcp.analysis.zero_window",
        dark_bg="#3B161B",
        dark_fg="#FFD6DB",
        dark_accent="#FF5C6C",
        light_bg="#FDE2E4",
        light_fg="#6E0D19",
        light_accent="#D92D3E",
        description="Packet loss, retransmissions, zero-window stalls, DNS/HTTP/TLS failures, or Windows Firewall drops",
        priority=10,
    ),
    ColorRule(
        name="TCP Reset (RST)",
        filter_expr="tcp.flags.reset == 1",
        dark_bg="#421C14",
        dark_fg="#FFE0D6",
        dark_accent="#FF7A59",
        light_bg="#FFE5DC",
        light_fg="#7A2008",
        light_accent="#E04F26",
        description="TCP connection abruptly terminated or refused",
        priority=20,
    ),
    ColorRule(
        name="ICMP Errors",
        filter_expr="icmp.type in {3 4 5 11 12}",
        dark_bg="#3D2314",
        dark_fg="#FFE6CC",
        dark_accent="#F59E0B",
        light_bg="#FEF0D7",
        light_fg="#78350F",
        light_accent="#D97706",
        description="Destination unreachable, TTL expired, or MTU fragmentation needed",
        priority=30,
    ),
    ColorRule(
        name="TCP Warnings (Dup ACK / Out-of-Order)",
        filter_expr="tcp.analysis.duplicate_ack || tcp.analysis.out_of_order",
        dark_bg="#362D14",
        dark_fg="#FFF3C4",
        dark_accent="#EAB308",
        light_bg="#FEF9C3",
        light_fg="#664D03",
        light_accent="#CA8A04",
        description="Out-of-order segments or duplicate ACKs (early sign of packet loss)",
        priority=40,
    ),
    ColorRule(
        name="TCP Handshake / Close (SYN / FIN)",
        filter_expr="tcp.flags.syn == 1 || tcp.flags.fin == 1",
        dark_bg="#252A34",
        dark_fg="#CBD5E1",
        dark_accent="#94A3B8",
        light_bg="#E2E8F0",
        light_fg="#1E293B",
        light_accent="#64748B",
        description="New TCP connection setup (SYN) or graceful close (FIN)",
        priority=50,
    ),
    ColorRule(
        name="TLS / HTTPS",
        filter_expr="tls",
        dark_bg="#162E2A",
        dark_fg="#CCFBF1",
        dark_accent="#2DD4BF",
        light_bg="#CCFBF1",
        light_fg="#115E59",
        light_accent="#0D9488",
        description="Encrypted HTTPS / TLS web and API traffic",
        priority=60,
    ),
    ColorRule(
        name="HTTP",
        filter_expr="http",
        dark_bg="#162E1E",
        dark_fg="#DCFCE7",
        dark_accent="#4ADE80",
        light_bg="#DCFCE7",
        light_fg="#14532D",
        light_accent="#16A34A",
        description="Unencrypted HTTP web requests and responses",
        priority=70,
    ),
    ColorRule(
        name="DNS",
        filter_expr="dns",
        dark_bg="#17253B",
        dark_fg="#DBEAFE",
        dark_accent="#60A5FA",
        light_bg="#DBEAFE",
        light_fg="#1E3A8A",
        light_accent="#2563EB",
        description="Domain name lookups and answers (including mDNS/LLMNR)",
        priority=80,
    ),
    ColorRule(
        name="SMB / File Sharing",
        filter_expr="smb2",
        dark_bg="#2A1F3D",
        dark_fg="#EDE9FE",
        dark_accent="#A78BFA",
        light_bg="#EDE9FE",
        light_fg="#4C1D95",
        light_accent="#7C3AED",
        description="Windows / NAS local file sharing (SMB1/2/3)",
        priority=90,
    ),
    ColorRule(
        name="DHCP & ARP",
        filter_expr="dhcp || arp",
        dark_bg="#33291A",
        dark_fg="#FDE68A",
        dark_accent="#FBBF24",
        light_bg="#FEF3C7",
        light_fg="#78350F",
        light_accent="#D97706",
        description="Local IP lease negotiation (DHCP) and MAC address resolution (ARP)",
        priority=100,
    ),
    ColorRule(
        name="QUIC / Gaming / UDP",
        filter_expr="udp",
        dark_bg="#1B2838",
        dark_fg="#BAE6FD",
        dark_accent="#38BDF8",
        light_bg="#E0F2FE",
        light_fg="#0C4A6E",
        light_accent="#0284C7",
        description="UDP streams (HTTP/3 QUIC, online gaming, VoIP/Discord)",
        priority=110,
    ),
    ColorRule(
        name="ICMP Ping",
        filter_expr="icmp",
        dark_bg="#2E1E38",
        dark_fg="#F5D0FE",
        dark_accent="#E879F9",
        light_bg="#FAE8FF",
        light_fg="#701A75",
        light_accent="#C026D3",
        description="ICMP / ICMPv6 echo requests, replies, and neighbor discovery",
        priority=120,
    ),
    ColorRule(
        name="Broadcast / Multicast",
        filter_expr="broadcast || multicast",
        dark_bg="#232329",
        dark_fg="#A1A1AA",
        dark_accent="#71717A",
        light_bg="#F4F4F5",
        light_fg="#52525B",
        light_accent="#A1A1AA",
        description="LAN discovery chatter (mDNS, SSDP, NetBIOS, broadcasts)",
        priority=130,
    ),
    ColorRule(
        name="Default TCP",
        filter_expr="tcp",
        dark_bg="#1A222E",
        dark_fg="#E2E8F0",
        dark_accent="#475569",
        light_bg="#F8FAFC",
        light_fg="#0F172A",
        light_accent="#CBD5E1",
        description="Standard TCP data packets",
        priority=140,
    ),
)

_ICMP_ERROR_TYPES = frozenset({3, 4, 5, 11, 12})


def match_color_rule(
    protocol: str,
    protocols_stack: str,
    tcp_flags: int,
    expert_mask: int,
    app_meta: dict | None,
    dst: str,
    disabled_rules: set[int] | None = None,
) -> int:
    """Fast O(1) priority matcher returning index into DEFAULT_COLOR_RULES (or -1)."""
    dis = disabled_rules or ()

    def _ok(rule_idx: int) -> bool:
        return rule_idx not in dis

    # 0: Bad TCP / Critical Errors
    if _ok(0) and (
        expert_mask
        & (
            EXPERT_MASK_ERROR
            | EXPERT_MASK_RETRANS
            | EXPERT_MASK_ZERO_WINDOW
            | EXPERT_MASK_PKTMON_DROP
        )
    ):
        return 0
    # 1: TCP Reset
    if _ok(1) and (tcp_flags & TCP_RST):
        return 1
    # 2: ICMP Errors
    proto_upper = protocol.upper()
    if _ok(2) and proto_upper in ("ICMP", "ICMPV6") and app_meta:
        icmp_type = app_meta.get("icmp.type")
        if icmp_type in _ICMP_ERROR_TYPES:
            return 2
    # 3: TCP Warnings (Dup ACK / Out of Order)
    if _ok(3) and (expert_mask & (EXPERT_MASK_DUP_ACK | EXPERT_MASK_OUT_OF_ORDER)):
        return 3
    # 4: TCP Handshake / Close
    if _ok(4) and (tcp_flags & (TCP_SYN | TCP_FIN)):
        return 4
    # 5: TLS / HTTPS
    if _ok(5) and (proto_upper in ("TLS", "SSL", "HTTPS") or "tls" in protocols_stack):
        return 5
    # 6: HTTP
    if _ok(6) and (proto_upper == "HTTP" or "http" in protocols_stack):
        return 6
    # 7: DNS / mDNS / LLMNR
    if _ok(7) and proto_upper in ("DNS", "MDNS", "LLMNR", "NBNS"):
        return 7
    # 8: SMB
    if _ok(8) and (proto_upper in ("SMB", "SMB2", "SMB3") or "smb" in protocols_stack):
        return 8
    # 9: DHCP & ARP
    if _ok(9) and proto_upper in ("DHCP", "ARP", "RARP", "DHCPV6"):
        return 9
    # 12: Broadcast / Multicast check before generic UDP/TCP for chatter like SSDP
    if _ok(12) and (
        proto_upper == "SSDP"
        or dst in ("255.255.255.255", "ff:ff:ff:ff:ff:ff")
        or dst.startswith(("224.", "239.", "ff02::"))
    ):
        return 12
    # 10: QUIC / Gaming / UDP
    if _ok(10) and (proto_upper in ("QUIC", "UDP", "STUN", "NTP", "RTP", "WIREGUARD") or "udp" in protocols_stack):
        return 10
    # 11: ICMP Ping
    if _ok(11) and proto_upper in ("ICMP", "ICMPV6"):
        return 11
    # 13: Default TCP
    if _ok(13) and (proto_upper in ("TCP", "RDP") or "tcp" in protocols_stack):
        return 13
    return -1
