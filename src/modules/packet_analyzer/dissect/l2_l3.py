"""Pure-Python Layer 2 & Layer 3 dissectors (Ethernet, VLAN, ARP, IPv4, IPv6, ICMP)."""
from __future__ import annotations

import ipaddress
import socket
import struct
from typing import Any, Optional

from modules.packet_analyzer.store.models import ProtocolField, ProtocolLayer

ETHERTYPES: dict[int, str] = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x8035: "RARP",
    0x8100: "802.1Q VLAN",
    0x86DD: "IPv6",
    0x88CC: "LLDP",
}

IP_PROTOS: dict[int, str] = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6-in-IPv4",
    47: "GRE",
    50: "ESP",
    58: "ICMPv6",
}

ICMP_TYPES: dict[int, str] = {
    0: "Echo (Ping) Reply",
    3: "Destination Unreachable",
    4: "Source Quench",
    5: "Redirect",
    8: "Echo (Ping) Request",
    11: "Time Exceeded",
    12: "Parameter Problem",
}

ICMP_UNREACH_CODES: dict[int, str] = {
    0: "Network Unreachable",
    1: "Host Unreachable",
    2: "Protocol Unreachable",
    3: "Port Unreachable",
    4: "Fragmentation Needed (MTU Blackhole)",
    13: "Communication Administratively Prohibited (Firewall)",
}

ICMPV6_TYPES: dict[int, str] = {
    1: "Destination Unreachable",
    2: "Packet Too Big",
    3: "Time Exceeded",
    128: "Echo Request",
    129: "Echo Reply",
    133: "Router Solicitation",
    134: "Router Advertisement",
    135: "Neighbor Solicitation",
    136: "Neighbor Advertisement",
}


def fmt_mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def dissect_link(
    raw: bytes, link_type: int
) -> tuple[Optional[ProtocolLayer], int, int, str, str, dict[str, Any]]:
    """Dissect Link Layer.

    Returns `(layer, next_offset, ethertype, src_mac, dst_mac, meta)`.
    """
    meta: dict[str, Any] = {}
    if link_type == 101:  # LINKTYPE_RAW (Raw IPv4/IPv6)
        if not raw:
            return None, 0, 0, "", "", meta
        ver = (raw[0] >> 4) & 0x0F
        etype = 0x0800 if ver == 4 else (0x86DD if ver == 6 else 0)
        return None, 0, etype, "", "", meta

    if link_type == 0 and len(raw) >= 4:  # BSD Null/Loopback
        fam = struct.unpack_from("<I", raw, 0)[0]
        etype = 0x0800 if fam == 2 else (0x86DD if fam in (24, 28, 30) else 0)
        layer = ProtocolLayer(
            name="null",
            display_name="Null/Loopback",
            summary=f"Family: {fam}",
            byte_offset=0,
            byte_length=4,
            fields=(
                ProtocolField(
                    "null.family", "Address Family", str(fam), fam, 0, 4,
                    "Loopback protocol family header."
                ),
            ),
        )
        return layer, 4, etype, "loopback", "loopback", meta

    # Default: Ethernet II (link_type == 1)
    if len(raw) < 14:
        return None, 0, 0, "", "", meta

    dst_mac = fmt_mac(raw[0:6])
    src_mac = fmt_mac(raw[6:12])
    etype = struct.unpack_from("!H", raw, 12)[0]
    offset = 14
    fields = [
        ProtocolField(
            "eth.dst", "Destination MAC", dst_mac, dst_mac, 0, 6,
            "Hardware MAC address of the next-hop receiver (ff:ff:ff:ff:ff:ff = LAN broadcast)."
        ),
        ProtocolField(
            "eth.src", "Source MAC", src_mac, src_mac, 6, 6,
            "Hardware MAC address of the sending network adapter."
        ),
        ProtocolField(
            "eth.type", "EtherType", f"0x{etype:04x} ({ETHERTYPES.get(etype, 'Unknown')})",
            etype, 12, 2, "Identifies the network-layer protocol carried inside this Ethernet frame."
        ),
    ]
    # 802.1Q VLAN tag
    if etype == 0x8100 and len(raw) >= 18:
        tci, inner_etype = struct.unpack_from("!HH", raw, 14)
        vlan_id = tci & 0x0FFF
        fields.append(
            ProtocolField(
                "vlan.id", "802.1Q VLAN ID", str(vlan_id), vlan_id, 14, 2,
                "Virtual LAN identifier tag."
            )
        )
        etype = inner_etype
        offset = 18

    meta["eth.src"] = src_mac
    meta["eth.dst"] = dst_mac
    layer = ProtocolLayer(
        name="eth",
        display_name="Ethernet II",
        summary=f"Src: {src_mac}, Dst: {dst_mac}, Type: {ETHERTYPES.get(etype, hex(etype))}",
        byte_offset=0,
        byte_length=offset,
        fields=tuple(fields),
    )
    return layer, offset, etype, src_mac, dst_mac, meta


def dissect_arp(raw: bytes, offset: int) -> tuple[Optional[ProtocolLayer], str, str, str, dict[str, Any]]:
    """Dissect ARP packet; returns `(layer, src_ip, dst_ip, info, meta)`."""
    if len(raw) < offset + 28:
        return None, "", "", "Malformed ARP", {}
    htype, ptype, hlen, plen, opcode = struct.unpack_from("!HHBBH", raw, offset)
    sha = fmt_mac(raw[offset + 8 : offset + 14])
    spa = socket.inet_ntoa(raw[offset + 14 : offset + 18])
    tha = fmt_mac(raw[offset + 18 : offset + 24])
    tpa = socket.inet_ntoa(raw[offset + 24 : offset + 28])

    op_name = {1: "Request", 2: "Reply"}.get(opcode, f"Opcode {opcode}")
    if opcode == 1:
        if spa == tpa:
            info = f"Gratuitous ARP for {spa} (is at {sha})"
        else:
            info = f"Who has {tpa}? Tell {spa}"
    elif opcode == 2:
        info = f"{spa} is at {sha}"
    else:
        info = f"ARP {op_name}: {spa} -> {tpa}"

    meta = {
        "arp.opcode": opcode,
        "arp.src.hw_mac": sha,
        "arp.src.proto_ipv4": spa,
        "arp.dst.proto_ipv4": tpa,
    }
    fields = (
        ProtocolField("arp.opcode", "Opcode", f"{op_name} ({opcode})", opcode, offset + 6, 2,
                      "1 = Request ('Who has this IP?'), 2 = Reply ('This IP is at my MAC')."),
        ProtocolField("arp.src.hw_mac", "Sender MAC", sha, sha, offset + 8, 6,
                      "Hardware address of the device sending this ARP message."),
        ProtocolField("arp.src.proto_ipv4", "Sender IP", spa, spa, offset + 14, 4,
                      "IPv4 address claimed by the ARP sender."),
        ProtocolField("arp.dst.hw_mac", "Target MAC", tha, tha, offset + 18, 6,
                      "Target hardware address (00:00:00:00:00:00 in requests)."),
        ProtocolField("arp.dst.proto_ipv4", "Target IP", tpa, tpa, offset + 24, 4,
                      "IPv4 address being queried or answered."),
    )
    layer = ProtocolLayer(
        name="arp",
        display_name="Address Resolution Protocol (ARP)",
        summary=info,
        byte_offset=offset,
        byte_length=28,
        fields=fields,
    )
    return layer, spa, tpa, info, meta


def dissect_ipv4(
    raw: bytes, offset: int
) -> tuple[Optional[ProtocolLayer], int, int, int, str, str, int, dict[str, Any]]:
    """Dissect IPv4 header.

    Returns `(layer, payload_offset, payload_end, proto_num, src_ip, dst_ip, ttl, meta)`.
    """
    if len(raw) < offset + 20:
        return None, offset, len(raw), 0, "", "", 0, {}

    ver_ihl, dscp_ecn, total_len, ident, flags_frag, ttl, proto, checksum = struct.unpack_from(
        "!BBHHHBBH", raw, offset
    )
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(raw) < offset + ihl:
        return None, offset, len(raw), 0, "", "", 0, {}

    src_ip = socket.inet_ntoa(raw[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntoa(raw[offset + 16 : offset + 20])
    df = bool(flags_frag & 0x4000)
    mf = bool(flags_frag & 0x2000)
    frag_off = (flags_frag & 0x1FFF) * 8

    payload_offset = offset + ihl
    payload_end = min(len(raw), offset + total_len) if total_len >= ihl else len(raw)

    proto_name = IP_PROTOS.get(proto, str(proto))
    fields = (
        ProtocolField("ip.version", "Version", "4", 4, offset, 1, "IP protocol version (IPv4)."),
        ProtocolField("ip.hdr_len", "Header Length", f"{ihl} bytes", ihl, offset, 1, "IPv4 header length."),
        ProtocolField("ip.len", "Total Length", f"{total_len} bytes", total_len, offset + 2, 2,
                      "Total IPv4 packet length including header and payload."),
        ProtocolField("ip.id", "Identification", f"0x{ident:04x} ({ident})", ident, offset + 4, 2,
                      "Fragmentation identifier."),
        ProtocolField("ip.flags.df", "Don't Fragment (DF)", str(df), df, offset + 6, 2,
                      "If set, routers cannot fragment this packet and must return ICMP Frag Needed if > MTU."),
        ProtocolField("ip.frag_offset", "Fragment Offset", str(frag_off), frag_off, offset + 6, 2,
                      f"Byte offset in reassembled packet (More Fragments={mf})."),
        ProtocolField("ip.ttl", "Time to Live (TTL)", str(ttl), ttl, offset + 8, 1,
                      "Maximum router hops remaining before the packet is discarded."),
        ProtocolField("ip.proto", "Protocol", f"{proto_name} ({proto})", proto, offset + 9, 1,
                      "Next-layer transport protocol carried inside IPv4."),
        ProtocolField("ip.checksum", "Header Checksum", f"0x{checksum:04x}", checksum, offset + 10, 2,
                      "IPv4 header integrity checksum."),
        ProtocolField("ip.src", "Source Address", src_ip, src_ip, offset + 12, 4,
                      "IPv4 address of the sender."),
        ProtocolField("ip.dst", "Destination Address", dst_ip, dst_ip, offset + 16, 4,
                      "IPv4 address of the recipient."),
    )
    meta = {
        "ip.src": src_ip,
        "ip.dst": dst_ip,
        "ip.ttl": ttl,
        "ip.proto": proto,
        "ip.flags.df": df,
    }
    layer = ProtocolLayer(
        name="ip",
        display_name="Internet Protocol Version 4 (IPv4)",
        summary=f"Src: {src_ip}, Dst: {dst_ip}, TTL: {ttl}, Proto: {proto_name}",
        byte_offset=offset,
        byte_length=ihl,
        fields=fields,
    )
    return layer, payload_offset, payload_end, proto, src_ip, dst_ip, ttl, meta


def dissect_ipv6(
    raw: bytes, offset: int
) -> tuple[Optional[ProtocolLayer], int, int, int, str, str, int, dict[str, Any]]:
    """Dissect IPv6 fixed 40-byte header."""
    if len(raw) < offset + 40:
        return None, offset, len(raw), 0, "", "", 0, {}
    ver_tc_fl, payload_len, next_hdr, hop_limit = struct.unpack_from("!IHBB", raw, offset)
    src_ip = str(ipaddress.IPv6Address(raw[offset + 8 : offset + 24]))
    dst_ip = str(ipaddress.IPv6Address(raw[offset + 24 : offset + 40]))
    payload_offset = offset + 40
    payload_end = min(len(raw), payload_offset + payload_len)
    proto_name = IP_PROTOS.get(next_hdr, str(next_hdr))

    fields = (
        ProtocolField("ipv6.version", "Version", "6", 6, offset, 1, "IP protocol version (IPv6)."),
        ProtocolField("ipv6.plen", "Payload Length", f"{payload_len} bytes", payload_len, offset + 4, 2,
                      "Length of IPv6 payload following the 40-byte header."),
        ProtocolField("ipv6.nxt", "Next Header", f"{proto_name} ({next_hdr})", next_hdr, offset + 6, 1,
                      "Transport protocol or extension header following IPv6."),
        ProtocolField("ipv6.hlim", "Hop Limit", str(hop_limit), hop_limit, offset + 7, 1,
                      "Maximum router hops remaining (IPv6 equivalent of TTL)."),
        ProtocolField("ipv6.src", "Source Address", src_ip, src_ip, offset + 8, 16,
                      "IPv6 address of the sender."),
        ProtocolField("ipv6.dst", "Destination Address", dst_ip, dst_ip, offset + 24, 16,
                      "IPv6 address of the recipient."),
    )
    meta = {
        "ipv6.src": src_ip,
        "ipv6.dst": dst_ip,
        "ip.ttl": hop_limit,
        "ip.proto": next_hdr,
    }
    layer = ProtocolLayer(
        name="ipv6",
        display_name="Internet Protocol Version 6 (IPv6)",
        summary=f"Src: {src_ip}, Dst: {dst_ip}, Hop Limit: {hop_limit}, Next: {proto_name}",
        byte_offset=offset,
        byte_length=40,
        fields=fields,
    )
    return layer, payload_offset, payload_end, next_hdr, src_ip, dst_ip, hop_limit, meta


def dissect_icmp(
    raw: bytes, offset: int, end: int, is_v6: bool = False
) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect ICMPv4 or ICMPv6."""
    if end - offset < 4:
        return None, "Malformed ICMP", {}
    icmp_type, icmp_code, checksum = struct.unpack_from("!BBH", raw, offset)
    type_map = ICMPV6_TYPES if is_v6 else ICMP_TYPES
    type_label = type_map.get(icmp_type, f"Type {icmp_type}")

    extra_desc = ""
    next_hop_mtu = 0
    orig_summary = ""
    orig_fields: list[ProtocolField] = []
    orig_meta: dict[str, Any] = {}
    if not is_v6 and icmp_type == 3:
        extra_desc = ICMP_UNREACH_CODES.get(icmp_code, f"Code {icmp_code}")
        if icmp_code == 4 and end - offset >= 8:
            next_hop_mtu = struct.unpack_from("!H", raw, offset + 6)[0]
            if next_hop_mtu:
                extra_desc += f" (Next-Hop MTU={next_hop_mtu})"
    elif not is_v6 and icmp_type in (0, 8) and end - offset >= 8:
        ident, seq = struct.unpack_from("!HH", raw, offset + 4)
        extra_desc = f"id=0x{ident:04x}, seq={seq}"

    # Decode embedded original IPv4 + L4 ports inside ICMP Error (Type 3 or 11)
    if not is_v6 and icmp_type in (3, 11) and end - offset >= 28:
        emb = offset + 8
        if (raw[emb] >> 4) == 4:
            e_ihl = (raw[emb] & 0x0F) * 4
            if e_ihl >= 20 and emb + e_ihl <= end:
                e_proto = raw[emb + 9]
                e_dst = socket.inet_ntoa(raw[emb + 16 : emb + 20])
                e_pname = IP_PROTOS.get(e_proto, str(e_proto))
                orig_meta["icmp.orig.proto"] = e_pname
                orig_meta["icmp.orig.dst"] = e_dst
                orig_fields.append(
                    ProtocolField("icmp.orig.dst", "Original Destination IP", e_dst, e_dst, emb + 16, 4,
                                  "Destination IP of the original packet that triggered this ICMP error.")
                )
                if e_proto in (6, 17) and emb + e_ihl + 4 <= end:
                    e_sp, e_dp = struct.unpack_from("!HH", raw, emb + e_ihl)
                    orig_meta["icmp.orig.srcport"] = e_sp
                    orig_meta["icmp.orig.dstport"] = e_dp
                    orig_summary = f"Original {e_pname} {e_sp}->{e_dp} to {e_dst}"
                    orig_fields.append(
                        ProtocolField("icmp.orig.srcport", "Original Source Port", str(e_sp), e_sp,
                                      emb + e_ihl, 2, "Source port of the failed packet.")
                    )
                    orig_fields.append(
                        ProtocolField("icmp.orig.dstport", "Original Destination Port", str(e_dp), e_dp,
                                      emb + e_ihl + 2, 2, "Destination port that rejected or dropped the packet.")
                    )
                else:
                    orig_summary = f"Original {e_pname} to {e_dst}"

    info = f"{type_label}" + (f" ({extra_desc})" if extra_desc else "")
    if orig_summary:
        info += f" [{orig_summary}]"
    fields = [
        ProtocolField("icmp.type", "Type", f"{icmp_type} ({type_label})", icmp_type, offset, 1,
                      "ICMP message type (8=Ping Request, 0=Ping Reply, 3=Destination Unreachable, 11=Time Exceeded)."),
        ProtocolField("icmp.code", "Code", f"{icmp_code}" + (f" ({extra_desc})" if extra_desc else ""),
                      icmp_code, offset + 1, 1, "Sub-code giving the exact reason for this ICMP message."),
        ProtocolField("icmp.checksum", "Checksum", f"0x{checksum:04x}", checksum, offset + 2, 2,
                      "ICMP integrity checksum."),
    ]
    if next_hop_mtu:
        fields.append(
            ProtocolField("icmp.mtu", "Next-Hop MTU", str(next_hop_mtu), next_hop_mtu, offset + 6, 2,
                          "Maximum packet size supported by the next network link.")
        )
    fields.extend(orig_fields)

    proto_key = "icmpv6" if is_v6 else "icmp"
    layer = ProtocolLayer(
        name=proto_key,
        display_name="Internet Control Message Protocol v6" if is_v6 else "Internet Control Message Protocol (ICMP)",
        summary=info,
        byte_offset=offset,
        byte_length=end - offset,
        fields=tuple(fields),
    )
    meta = {
        "icmp.type": icmp_type,
        "icmp.code": icmp_code,
        "icmp.mtu": next_hop_mtu,
        **orig_meta,
    }
    return layer, info, meta
