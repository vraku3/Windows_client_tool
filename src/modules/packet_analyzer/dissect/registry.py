"""Unified Dissector Pipeline: fast-path ingest + on-demand full byte-offset tree."""
from __future__ import annotations

from typing import Any

from modules.packet_analyzer.capture.base import RawPacket
from modules.packet_analyzer.dissect.l2_l3 import (
    dissect_arp,
    dissect_icmp,
    dissect_ipv4,
    dissect_ipv6,
    dissect_link,
)
from modules.packet_analyzer.dissect.l4 import dissect_tcp, dissect_udp
from modules.packet_analyzer.dissect.l7 import (
    dissect_dhcp,
    dissect_dns,
    dissect_http,
    dissect_igmp,
    dissect_ntp,
    dissect_quic,
    dissect_smb,
    dissect_ssdp,
    dissect_stun,
    dissect_tls,
    dissect_wireguard,
)
from modules.packet_analyzer.store.models import (
    FastDissectResult,
    ProtocolField,
    ProtocolLayer,
)


def _canonical_stream_key(
    proto: str, ip1: str, p1: int, ip2: str, p2: int
) -> tuple[str, str, int, str, int]:
    if (ip1, p1) <= (ip2, p2):
        return (proto, ip1, p1, ip2, p2)
    return (proto, ip2, p2, ip1, p1)


def _dissect_core(
    raw: bytes, link_type: int, frame_num: int = 1
) -> tuple[FastDissectResult, tuple[ProtocolLayer, ...]]:
    layers: list[ProtocolLayer] = []
    stack: list[str] = ["frame"]
    meta: dict[str, Any] = {}

    # Frame pseudo-layer
    layers.append(
        ProtocolLayer(
            name="frame",
            display_name=f"Frame {frame_num}: {len(raw)} bytes on wire",
            summary=f"Frame {frame_num}, Length: {len(raw)} bytes, LinkType: {link_type}",
            byte_offset=0,
            byte_length=len(raw),
            fields=(
                ProtocolField("frame.number", "Frame Number", str(frame_num), frame_num, 0, len(raw),
                              "Sequential packet number in this capture."),
                ProtocolField("frame.len", "Frame Length", f"{len(raw)} bytes", len(raw), 0, len(raw),
                              "Total bytes captured on the wire."),
            ),
        )
    )

    l2_layer, offset, etype, src_mac, dst_mac, l2_meta = dissect_link(raw, link_type)
    meta.update(l2_meta)
    if l2_layer is not None:
        layers.append(l2_layer)
        stack.append(l2_layer.name)

    src = src_mac
    dst = dst_mac
    src_port = -1
    dst_port = -1
    protocol = "ETH" if l2_layer else "RAW"
    info = l2_layer.summary if l2_layer else f"Raw frame ({len(raw)} bytes)"
    tcp_flags = 0
    tcp_seq = 0
    tcp_ack = 0
    tcp_win = 0
    tcp_payload_len = 0
    ip_proto = 0
    ip_ttl = 0
    stream_key = None

    if etype == 0x0806:  # ARP
        arp_layer, spa, tpa, arp_info, arp_meta = dissect_arp(raw, offset)
        if arp_layer:
            layers.append(arp_layer)
            stack.append("arp")
            meta.update(arp_meta)
            src = spa or src_mac
            dst = tpa or dst_mac
            protocol = "ARP"
            info = arp_info

    elif etype in (0x0800, 0x86DD):
        if etype == 0x0800:
            l3_layer, l4_off, l4_end, ip_proto, src, dst, ip_ttl, l3_meta = dissect_ipv4(raw, offset)
        else:
            l3_layer, l4_off, l4_end, ip_proto, src, dst, ip_ttl, l3_meta = dissect_ipv6(raw, offset)

        if l3_layer:
            layers.append(l3_layer)
            stack.append(l3_layer.name)
            meta.update(l3_meta)
            protocol = "IPv4" if etype == 0x0800 else "IPv6"
            info = l3_layer.summary

            if ip_proto == 2:  # IGMP
                igmp_layer, igmp_info, igmp_meta = dissect_igmp(raw, l4_off, l4_end)
                if igmp_layer:
                    layers.append(igmp_layer)
                    stack.append("igmp")
                    meta.update(igmp_meta)
                    protocol = "IGMP"
                    info = igmp_info

            elif ip_proto in (1, 58):  # ICMP / ICMPv6
                icmp_layer, icmp_info, icmp_meta = dissect_icmp(raw, l4_off, l4_end, is_v6=(ip_proto == 58))
                if icmp_layer:
                    layers.append(icmp_layer)
                    stack.append(icmp_layer.name)
                    meta.update(icmp_meta)
                    protocol = "ICMPv6" if ip_proto == 58 else "ICMP"
                    info = icmp_info

            elif ip_proto == 6:  # TCP
                (
                    tcp_layer,
                    app_off,
                    src_port,
                    dst_port,
                    tcp_flags,
                    tcp_seq,
                    tcp_ack,
                    tcp_win,
                    tcp_payload_len,
                    tcp_info,
                    tcp_meta,
                ) = dissect_tcp(raw, l4_off, l4_end)
                if tcp_layer:
                    layers.append(tcp_layer)
                    stack.append("tcp")
                    meta.update(tcp_meta)
                    protocol = "TCP"
                    info = tcp_info
                    stream_key = _canonical_stream_key("TCP", src, src_port, dst, dst_port)

                    ports = {src_port, dst_port}
                    if tcp_payload_len > 0:
                        l7_layer = None
                        l7_info = ""
                        l7_meta: dict[str, Any] = {}
                        # HTTP
                        l7_layer, l7_info, l7_meta = dissect_http(raw, app_off, l4_end)
                        if l7_layer:
                            protocol = "HTTP"
                        # TLS
                        if l7_layer is None and (443 in ports or 8443 in ports or 3389 in ports or raw[app_off] in (20, 21, 22, 23)):
                            l7_layer, l7_info, l7_meta = dissect_tls(raw, app_off, l4_end)
                            if l7_layer:
                                protocol = "TLS"
                        # SMB
                        if l7_layer is None and (445 in ports or 139 in ports):
                            l7_layer, l7_info, l7_meta = dissect_smb(raw, app_off, l4_end)
                            if l7_layer:
                                protocol = "SMB2" if l7_meta.get("smb.version", 2) >= 2 else "SMB"
                        # DNS over TCP
                        if l7_layer is None and 53 in ports and l4_end - app_off >= 14:
                            l7_layer, l7_info, l7_meta = dissect_dns(raw, app_off + 2, l4_end, "DNS")
                            if l7_layer:
                                protocol = "DNS"

                        if l7_layer:
                            layers.append(l7_layer)
                            stack.append(l7_layer.name)
                            meta.update(l7_meta)
                            info = l7_info
                    elif 3389 in ports:
                        protocol = "RDP"

            elif ip_proto == 17:  # UDP
                udp_layer, app_off, src_port, dst_port, udp_plen, udp_info, udp_meta = dissect_udp(
                    raw, l4_off, l4_end
                )
                if udp_layer:
                    layers.append(udp_layer)
                    stack.append("udp")
                    meta.update(udp_meta)
                    protocol = "UDP"
                    info = udp_info
                    stream_key = _canonical_stream_key("UDP", src, src_port, dst, dst_port)

                    ports = {src_port, dst_port}
                    if udp_plen > 0:
                        l7_layer = None
                        l7_info = ""
                        l7_meta = {}
                        if 53 in ports:
                            l7_layer, l7_info, l7_meta = dissect_dns(raw, app_off, l4_end, "DNS")
                            if l7_layer:
                                protocol = "DNS"
                        elif 5353 in ports:
                            l7_layer, l7_info, l7_meta = dissect_dns(raw, app_off, l4_end, "mDNS")
                            if l7_layer:
                                protocol = "mDNS"
                        elif 5355 in ports:
                            l7_layer, l7_info, l7_meta = dissect_dns(raw, app_off, l4_end, "LLMNR")
                            if l7_layer:
                                protocol = "LLMNR"
                        elif 137 in ports:
                            l7_layer, l7_info, l7_meta = dissect_dns(raw, app_off, l4_end, "NBNS")
                            if l7_layer:
                                protocol = "NBNS"
                        elif 67 in ports or 68 in ports:
                            l7_layer, l7_info, l7_meta = dissect_dhcp(raw, app_off, l4_end)
                            if l7_layer:
                                protocol = "DHCP"
                        elif 1900 in ports:
                            l7_layer, l7_info, l7_meta = dissect_ssdp(raw, app_off, l4_end)
                            if l7_layer:
                                protocol = "SSDP"
                        elif 123 in ports:
                            l7_layer, l7_info, l7_meta = dissect_ntp(raw, app_off, l4_end)
                            if l7_layer:
                                protocol = "NTP"
                        elif 51820 in ports:
                            l7_layer, l7_info, l7_meta = dissect_wireguard(raw, app_off, l4_end)
                            if l7_layer:
                                protocol = "WireGuard"
                        elif 3478 in ports or 19302 in ports:
                            l7_layer, l7_info, l7_meta = dissect_stun(raw, app_off, l4_end)
                            if l7_layer:
                                protocol = "STUN"
                        elif 443 in ports:
                            l7_layer, l7_info, l7_meta = dissect_quic(raw, app_off, l4_end)
                            if l7_layer:
                                protocol = "QUIC"
                        else:
                            # Opportunistic STUN magic-cookie check on gaming/WebRTC ephemeral UDP ports
                            l7_layer, l7_info, l7_meta = dissect_stun(raw, app_off, l4_end)
                            if l7_layer:
                                protocol = "STUN"

                        if l7_layer:
                            layers.append(l7_layer)
                            stack.append(l7_layer.name)
                            meta.update(l7_meta)
                            info = l7_info

    fast = FastDissectResult(
        timestamp=0.0,
        length=len(raw),
        cap_length=len(raw),
        link_type=link_type,
        raw_bytes=raw,
        src=src,
        dst=dst,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        protocols_stack=":".join(stack),
        info=info,
        tcp_flags=tcp_flags,
        tcp_seq=tcp_seq,
        tcp_ack=tcp_ack,
        tcp_win=tcp_win,
        tcp_payload_len=tcp_payload_len,
        ip_proto=ip_proto,
        ip_ttl=ip_ttl,
        stream_key=stream_key,
        app_meta=meta if meta else None,
    )
    return fast, tuple(layers)


def fast_dissect(pkt: RawPacket) -> FastDissectResult:
    """Fast-path dissect a RawPacket into a columnar FastDissectResult."""
    fast, _layers = _dissect_core(pkt.raw_bytes, pkt.link_type, frame_num=1)
    fast.timestamp = pkt.timestamp
    fast.length = max(pkt.orig_length, len(pkt.raw_bytes))
    fast.cap_length = len(pkt.raw_bytes)
    fast.process_pid = pkt.process_pid
    fast.process_name = pkt.process_name
    fast.comment = pkt.comment
    fast.drop_reason = pkt.drop_reason
    return fast


def deep_dissect(raw: bytes, link_type: int, frame_num: int = 1) -> tuple[ProtocolLayer, ...]:
    """Full byte-offset ProtocolLayer tree for on-demand inspection."""
    _fast, layers = _dissect_core(raw, link_type, frame_num=frame_num)
    return layers
