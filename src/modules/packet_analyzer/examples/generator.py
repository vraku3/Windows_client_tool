"""7 Realistic Built-in Sample Captures (Synthetic Real Wire Bytes, Zero External Files)."""
from __future__ import annotations

from dataclasses import dataclass
import socket
import struct
from typing import Callable

from modules.packet_analyzer.capture.base import RawPacket
from modules.packet_analyzer.store.models import (
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
)


@dataclass(frozen=True, slots=True)
class SampleTraceSpec:
    id: str
    title: str
    category: str
    description: str
    what_you_will_see: str
    suggested_filters: tuple[str, ...]
    builder: Callable[[], list[RawPacket]]


# ---------------------------------------------------------------------------
# Low-level real binary frame builders (Ethernet + IPv4 + TCP/UDP/ICMP/ARP)
# ---------------------------------------------------------------------------
_MAC_PC = bytes.fromhex("3c7c3f112233")  # ASUS PC
_MAC_ROUTER = bytes.fromhex("50c7bf445566")  # TP-Link Router
_MAC_NAS = bytes.fromhex("001132778899")  # Synology NAS
_MAC_ROGUE = bytes.fromhex("deadbe123456")  # Rogue Device
_MAC_BCAST = b"\xff\xff\xff\xff\xff\xff"


def _eth(dst: bytes, src: bytes, etype: int, payload: bytes) -> bytes:
    return dst + src + struct.pack("!H", etype) + payload


def _ipv4(src_ip: str, dst_ip: str, proto: int, payload: bytes, ttl: int = 64, df: bool = True) -> bytes:
    total_len = 20 + len(payload)
    flags = 0x4000 if df else 0x0000
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0x1234, flags, ttl, proto, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return hdr + payload


def _tcp(
    src_ip: str, dst_ip: str, sp: int, dp: int, flags: int,
    seq: int = 1000, ack: int = 0, win: int = 65535, payload: bytes = b"",
    src_mac: bytes = _MAC_PC, dst_mac: bytes = _MAC_ROUTER,
) -> bytes:
    tcp_hdr = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 0x50, flags, win, 0, 0)
    return _eth(dst_mac, src_mac, 0x0800, _ipv4(src_ip, dst_ip, 6, tcp_hdr + payload))


def _udp(
    src_ip: str, dst_ip: str, sp: int, dp: int, payload: bytes,
    src_mac: bytes = _MAC_PC, dst_mac: bytes = _MAC_ROUTER,
) -> bytes:
    udp_hdr = struct.pack("!HHHH", sp, dp, 8 + len(payload), 0)
    return _eth(dst_mac, src_mac, 0x0800, _ipv4(src_ip, dst_ip, 17, udp_hdr + payload))


def _icmp(
    src_ip: str, dst_ip: str, itype: int, icode: int, rest: bytes = b"\x00\x01\x00\x01",
    payload: bytes = b"WinClientToolPingData",
    src_mac: bytes = _MAC_PC, dst_mac: bytes = _MAC_ROUTER,
) -> bytes:
    hdr = struct.pack("!BBH", itype, icode, 0) + rest + payload
    return _eth(dst_mac, src_mac, 0x0800, _ipv4(src_ip, dst_ip, 1, hdr))


def _arp(opcode: int, sha: bytes, spa: str, tha: bytes, tpa: str, dst_mac: bytes = _MAC_BCAST) -> bytes:
    body = struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, opcode, sha, socket.inet_aton(spa), tha, socket.inet_aton(tpa),
    )
    return _eth(dst_mac, sha, 0x0806, body)


def _encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        out.append(len(b))
        out += b
    out.append(0)
    return bytes(out)


def _dns_query(txid: int, qname: str, qtype: int = 1) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return hdr + _encode_dns_name(qname) + struct.pack("!HH", qtype, 1)


def _dns_response(txid: int, qname: str, rcode: int = 0, answer_ip: str = "") -> bytes:
    flags = 0x8180 | (rcode & 0x0F)
    ancount = 1 if answer_ip else 0
    hdr = struct.pack("!HHHHHH", txid, flags, 1, ancount, 0, 0)
    qsec = _encode_dns_name(qname) + struct.pack("!HH", 1, 1)
    asec = b""
    if answer_ip:
        asec = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4) + socket.inet_aton(answer_ip)
    return hdr + qsec + asec


def _tls_client_hello(sni: str, version: int = 0x0303) -> bytes:
    sni_b = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_b)) + sni_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0, len(sni_list)) + sni_list
    exts = struct.pack("!H", len(sni_ext)) + sni_ext
    body = (
        struct.pack("!H", version)
        + (b"\x42" * 32)  # random
        + b"\x00"  # session_id len
        + struct.pack("!HH", 2, 0x1301)  # cipher suite TLS_AES_128_GCM_SHA256
        + b"\x01\x00"  # compression null
        + exts
    )
    hs = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, version, len(hs)) + hs


def _tls_server_hello(version: int = 0x0303) -> bytes:
    body = struct.pack("!H", version) + (b"\x99" * 32) + b"\x00" + struct.pack("!H", 0x1301) + b"\x00"
    hs = struct.pack("!B", 2) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, version, len(hs)) + hs


def _tls_alert(level: int, desc: int, version: int = 0x0303) -> bytes:
    return struct.pack("!BHHBB", 21, version, 2, level, desc)


def _dhcp_pkt(msg_type: int, xid: int, yiaddr: str = "0.0.0.0", siaddr: str = "0.0.0.0") -> bytes:
    op = 1 if msg_type in (1, 3, 4, 7, 8) else 2
    hdr = struct.pack(
        "!BBBBIHH4s4s4s4s16s192s",
        op, 1, 6, 0, xid, 0, 0x8000,
        b"\x00\x00\x00\x00",
        socket.inet_aton(yiaddr),
        socket.inet_aton(siaddr),
        b"\x00\x00\x00\x00",
        _MAC_PC + (b"\x00" * 10),
        b"\x00" * 192,
    )
    opts = b"\x63\x82\x53\x63" + bytes([53, 1, msg_type, 255])
    return hdr + opts


def _smb2_pkt(cmd: int, msg_id: int, is_resp: bool = False, status: int = 0) -> bytes:
    flags = 0x00000001 if is_resp else 0
    smb = struct.pack(
        "<4sHHIHHIQ",
        b"\xfeSMB", 64, 0, status, cmd, 1, flags, msg_id,
    ) + (b"\x00" * 32)
    nbss = b"\x00" + len(smb).to_bytes(3, "big")
    return nbss + smb


def _smb1_pkt() -> bytes:
    smb = b"\xffSMB\x72" + (b"\x00" * 32)
    return b"\x00" + len(smb).to_bytes(3, "big") + smb


# ---------------------------------------------------------------------------
# 7 Built-in Sample Trace Generators
# ---------------------------------------------------------------------------
def build_dns_sample() -> list[RawPacket]:
    t0 = 1733000000.0
    pkts: list[RawPacket] = []

    def add(dt: float, raw: bytes, proc: str = "svchost.exe", pid: int = 1420) -> None:
        pkts.append(RawPacket(t0 + dt, raw, len(raw), 1, process_pid=pid, process_name=proc))

    # 1. Fast normal lookup
    add(0.000, _udp("192.168.1.10", "192.168.1.1", 51001, 53, _dns_query(0x1001, "www.microsoft.com")))
    add(0.018, _udp("192.168.1.1", "192.168.1.10", 53, 51001, _dns_response(0x1001, "www.microsoft.com", 0, "23.215.0.136"), _MAC_ROUTER, _MAC_PC))
    # 2. NXDOMAIN
    add(0.120, _udp("192.168.1.10", "192.168.1.1", 51002, 53, _dns_query(0x1002, "typo-site.invalid")), "msedge.exe", 5520)
    add(0.145, _udp("192.168.1.1", "192.168.1.10", 53, 51002, _dns_response(0x1002, "typo-site.invalid", 3), _MAC_ROUTER, _MAC_PC), "msedge.exe", 5520)
    # 3. Slow DNS lookup (860ms)
    add(0.250, _udp("192.168.1.10", "192.168.1.1", 51003, 53, _dns_query(0x1003, "slow-tracker.net")))
    add(1.110, _udp("192.168.1.1", "192.168.1.10", 53, 51003, _dns_response(0x1003, "slow-tracker.net", 0, "198.51.100.44"), _MAC_ROUTER, _MAC_PC))
    # 4. SERVFAIL
    add(1.200, _udp("192.168.1.10", "192.168.1.1", 51004, 53, _dns_query(0x1004, "broken-upstream.org")))
    add(1.290, _udp("192.168.1.1", "192.168.1.10", 53, 51004, _dns_response(0x1004, "broken-upstream.org", 2), _MAC_ROUTER, _MAC_PC))
    # 5. Unanswered query (timeout) + Windows LLMNR fallback + Cloudflare 1.1.1.1 retry
    add(1.400, _udp("192.168.1.10", "192.168.1.1", 51005, 53, _dns_query(0x1005, "timeout-host.net")))
    add(2.050, _udp("192.168.1.10", "224.0.0.252", 52010, 5355, _dns_query(0x1006, "MY-OLD-PRINTER")))
    add(2.450, _udp("192.168.1.10", "1.1.1.1", 51006, 53, _dns_query(0x1007, "cloudflare.com")))
    add(2.462, _udp("1.1.1.1", "192.168.1.10", 53, 51006, _dns_response(0x1007, "cloudflare.com", 0, "104.16.132.229"), _MAC_ROUTER, _MAC_PC))
    return pkts


def build_tcp_sample() -> list[RawPacket]:
    t0 = 1733000100.0
    pkts: list[RawPacket] = []

    def add(dt: float, raw: bytes, proc: str = "chrome.exe", pid: int = 8104) -> None:
        pkts.append(RawPacket(t0 + dt, raw, len(raw), 1, process_pid=pid, process_name=proc))

    # Stream 0: Handshake + Data + 3 Dup ACKs + Fast Retrans + Zero Window + Recovery
    add(0.000, _tcp("192.168.1.10", "93.184.216.34", 54100, 443, TCP_SYN, seq=1000))
    add(0.022, _tcp("93.184.216.34", "192.168.1.10", 443, 54100, TCP_SYN | TCP_ACK, seq=5000, ack=1001, src_mac=_MAC_ROUTER, dst_mac=_MAC_PC))
    add(0.023, _tcp("192.168.1.10", "93.184.216.34", 54100, 443, TCP_ACK, seq=1001, ack=5001))
    add(0.040, _tcp("192.168.1.10", "93.184.216.34", 54100, 443, TCP_PSH | TCP_ACK, seq=1001, ack=5001, payload=b"A" * 500))
    add(0.060, _tcp("192.168.1.10", "93.184.216.34", 54100, 443, TCP_PSH | TCP_ACK, seq=1501, ack=5001, payload=b"B" * 500))
    # Server sends 3 Duplicate ACKs asking for 1501
    add(0.085, _tcp("93.184.216.34", "192.168.1.10", 443, 54100, TCP_ACK, seq=5001, ack=1501, src_mac=_MAC_ROUTER, dst_mac=_MAC_PC))
    add(0.090, _tcp("93.184.216.34", "192.168.1.10", 443, 54100, TCP_ACK, seq=5001, ack=1501, src_mac=_MAC_ROUTER, dst_mac=_MAC_PC))
    add(0.095, _tcp("93.184.216.34", "192.168.1.10", 443, 54100, TCP_ACK, seq=5001, ack=1501, src_mac=_MAC_ROUTER, dst_mac=_MAC_PC))
    # Fast Retransmission of seq 1501
    add(0.102, _tcp("192.168.1.10", "93.184.216.34", 54100, 443, TCP_PSH | TCP_ACK, seq=1501, ack=5001, payload=b"B" * 500))
    # RTO Retransmission of seq 1001
    add(0.560, _tcp("192.168.1.10", "93.184.216.34", 54100, 443, TCP_PSH | TCP_ACK, seq=1001, ack=5001, payload=b"A" * 500))
    # Server advertises Zero Window
    add(0.610, _tcp("93.184.216.34", "192.168.1.10", 443, 54100, TCP_ACK, seq=5001, ack=2001, win=0, src_mac=_MAC_ROUTER, dst_mac=_MAC_PC))
    add(1.820, _tcp("93.184.216.34", "192.168.1.10", 443, 54100, TCP_ACK, seq=5001, ack=2001, win=32768, src_mac=_MAC_ROUTER, dst_mac=_MAC_PC))
    add(1.900, _tcp("192.168.1.10", "93.184.216.34", 54100, 443, TCP_FIN | TCP_ACK, seq=2001, ack=5001))

    # Stream 1: Refused connection (SYN -> RST) on RDP 3389
    add(2.050, _tcp("192.168.1.10", "192.168.1.55", 54200, 3389, TCP_SYN, seq=9000), "mstsc.exe", 6020)
    add(2.054, _tcp("192.168.1.55", "192.168.1.10", 3389, 54200, TCP_RST | TCP_ACK, seq=0, ack=9001, src_mac=_MAC_NAS, dst_mac=_MAC_PC), "mstsc.exe", 6020)
    return pkts


def build_http_sample() -> list[RawPacket]:
    t0 = 1733000200.0
    pkts: list[RawPacket] = []

    def add(dt: float, raw: bytes, proc: str = "msedge.exe", pid: int = 4410) -> None:
        pkts.append(RawPacket(t0 + dt, raw, len(raw), 1, process_pid=pid, process_name=proc))

    # Stream 0: GET /index.html -> 200 OK with HTML object
    html_body = b"<!doctype html><html><body><h1>WinClientTool Sample Page</h1></body></html>"
    req1 = b"GET /index.html HTTP/1.1\r\nHost: local-dev.test\r\nUser-Agent: Edge\r\n\r\n"
    res1 = f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(html_body)}\r\n\r\n".encode() + html_body
    add(0.000, _tcp("192.168.1.10", "192.168.1.25", 55001, 8080, TCP_SYN, seq=100))
    add(0.004, _tcp("192.168.1.25", "192.168.1.10", 8080, 55001, TCP_SYN | TCP_ACK, seq=200, ack=101, src_mac=_MAC_NAS, dst_mac=_MAC_PC))
    add(0.005, _tcp("192.168.1.10", "192.168.1.25", 55001, 8080, TCP_PSH | TCP_ACK, seq=101, ack=201, payload=req1))
    add(0.032, _tcp("192.168.1.25", "192.168.1.10", 8080, 55001, TCP_PSH | TCP_ACK, seq=201, ack=101 + len(req1), payload=res1, src_mac=_MAC_NAS, dst_mac=_MAC_PC))

    # Stream 1: Slow API GET /api/v1/inventory -> 200 OK after 1.84s
    json_body = b'{"status":"ok","items":42,"latency_note":"slow database query"}'
    req2 = b"GET /api/v1/inventory HTTP/1.1\r\nHost: api.local-dev.test\r\n\r\n"
    res2 = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(json_body)}\r\n\r\n".encode() + json_body
    add(0.200, _tcp("192.168.1.10", "192.168.1.25", 55002, 8080, TCP_PSH | TCP_ACK, seq=10, ack=10, payload=req2))
    add(2.040, _tcp("192.168.1.25", "192.168.1.10", 8080, 55002, TCP_PSH | TCP_ACK, seq=10, ack=10 + len(req2), payload=res2, src_mac=_MAC_NAS, dst_mac=_MAC_PC))

    # Stream 2: 404 Not Found
    req3 = b"GET /missing-page.html HTTP/1.1\r\nHost: local-dev.test\r\n\r\n"
    res3 = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\nPage not found."
    add(2.100, _tcp("192.168.1.10", "192.168.1.25", 55003, 8080, TCP_PSH | TCP_ACK, seq=10, ack=10, payload=req3))
    add(2.125, _tcp("192.168.1.25", "192.168.1.10", 8080, 55003, TCP_PSH | TCP_ACK, seq=10, ack=10 + len(req3), payload=res3, src_mac=_MAC_NAS, dst_mac=_MAC_PC))

    # Stream 3: POST /api/v1/checkout -> 500 Server Error (cleartext POST note + 5xx error)
    req4 = b"POST /api/v1/checkout HTTP/1.1\r\nHost: api.local-dev.test\r\nAuthorization: Basic dGVzdDp0ZXN0\r\n\r\n{\"cart\":1}"
    res4 = b'HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\r\n{"error":"Database timeout"}'
    add(2.300, _tcp("192.168.1.10", "192.168.1.25", 55004, 8080, TCP_PSH | TCP_ACK, seq=10, ack=10, payload=req4))
    add(2.410, _tcp("192.168.1.25", "192.168.1.10", 8080, 55004, TCP_PSH | TCP_ACK, seq=10, ack=10 + len(req4), payload=res4, src_mac=_MAC_NAS, dst_mac=_MAC_PC))
    return pkts


def build_tls_sample() -> list[RawPacket]:
    t0 = 1733000300.0
    pkts: list[RawPacket] = []

    def add(dt: float, raw: bytes, proc: str = "firefox.exe", pid: int = 7210) -> None:
        pkts.append(RawPacket(t0 + dt, raw, len(raw), 1, process_pid=pid, process_name=proc))

    # Stream 0: Clean HTTPS to store.steampowered.com
    add(0.000, _tcp("192.168.1.10", "104.18.22.10", 56001, 443, TCP_SYN, seq=100))
    add(0.019, _tcp("104.18.22.10", "192.168.1.10", 443, 56001, TCP_SYN | TCP_ACK, seq=200, ack=101, src_mac=_MAC_ROUTER, dst_mac=_MAC_PC))
    add(0.025, _tcp("192.168.1.10", "104.18.22.10", 56001, 443, TCP_PSH | TCP_ACK, seq=101, ack=201, payload=_tls_client_hello("store.steampowered.com", 0x0303)))
    add(0.049, _tcp("104.18.22.10", "192.168.1.10", 443, 56001, TCP_PSH | TCP_ACK, seq=201, ack=250, payload=_tls_server_hello(0x0303), src_mac=_MAC_ROUTER, dst_mac=_MAC_PC))
    add(0.065, _tcp("192.168.1.10", "104.18.22.10", 56001, 443, TCP_PSH | TCP_ACK, seq=250, ack=300, payload=struct.pack("!BHH", 23, 0x0303, 32) + (b"\xaa" * 32)))

    # Stream 1: Expired Certificate -> Fatal TLS Alert
    add(0.300, _tcp("192.168.1.10", "198.51.100.77", 56002, 443, TCP_SYN, seq=500))
    add(0.328, _tcp("198.51.100.77", "192.168.1.10", 443, 56002, TCP_SYN | TCP_ACK, seq=600, ack=501, src_mac=_MAC_ROUTER, dst_mac=_MAC_PC))
    add(0.335, _tcp("192.168.1.10", "198.51.100.77", 56002, 443, TCP_PSH | TCP_ACK, seq=501, ack=601, payload=_tls_client_hello("expired.test-site.local", 0x0303)))
    add(0.365, _tcp("198.51.100.77", "192.168.1.10", 443, 56002, TCP_PSH | TCP_ACK, seq=601, ack=650, payload=_tls_server_hello(0x0303), src_mac=_MAC_ROUTER, dst_mac=_MAC_PC))
    add(0.382, _tcp("192.168.1.10", "198.51.100.77", 56002, 443, TCP_PSH | TCP_ACK, seq=650, ack=700, payload=_tls_alert(2, 45, 0x0303)))
    add(0.385, _tcp("192.168.1.10", "198.51.100.77", 56002, 443, TCP_RST | TCP_ACK, seq=657, ack=700))
    return pkts


def build_dhcp_arp_sample() -> list[RawPacket]:
    t0 = 1733000400.0
    pkts: list[RawPacket] = []

    def add(dt: float, raw: bytes) -> None:
        pkts.append(RawPacket(t0 + dt, raw, len(raw), 1))

    # DORA sequence
    add(0.000, _udp("0.0.0.0", "255.255.255.255", 68, 67, _dhcp_pkt(1, 0xAABB1122), _MAC_PC, _MAC_BCAST))
    add(0.035, _udp("192.168.1.1", "255.255.255.255", 67, 68, _dhcp_pkt(2, 0xAABB1122, "192.168.1.50", "192.168.1.1"), _MAC_ROUTER, _MAC_BCAST))
    add(0.042, _udp("0.0.0.0", "255.255.255.255", 68, 67, _dhcp_pkt(3, 0xAABB1122, "192.168.1.50", "192.168.1.1"), _MAC_PC, _MAC_BCAST))
    add(0.068, _udp("192.168.1.1", "255.255.255.255", 67, 68, _dhcp_pkt(5, 0xAABB1122, "192.168.1.50", "192.168.1.1"), _MAC_ROUTER, _MAC_BCAST))
    # Normal ARP for PC IP 192.168.1.50
    add(0.150, _arp(1, _MAC_PC, "192.168.1.50", b"\x00" * 6, "192.168.1.1"))
    add(0.153, _arp(2, _MAC_ROUTER, "192.168.1.1", _MAC_PC, "192.168.1.50", _MAC_PC))
    # Rogue device claims the EXACT same IP 192.168.1.50 -> Duplicate IP conflict!
    add(0.410, _arp(1, _MAC_ROGUE, "192.168.1.50", b"\x00" * 6, "192.168.1.50"))
    # Another adapter fell back to APIPA 169.254.42.19
    add(0.750, _arp(1, _MAC_NAS, "169.254.42.19", b"\x00" * 6, "169.254.42.19"))
    return pkts


def build_gaming_udp_sample() -> list[RawPacket]:
    t0 = 1733000500.0
    pkts: list[RawPacket] = []

    def add(dt: float, raw: bytes, proc: str = "GameClient.exe", pid: int = 9912) -> None:
        pkts.append(RawPacket(t0 + dt, raw, len(raw), 1, process_pid=pid, process_name=proc))

    # Steady 16ms UDP game ticks (60Hz), then a 145ms lag/jitter spike
    ts = 0.0
    for seq in range(1, 16):
        step = 0.145 if seq == 10 else 0.016
        ts += step
        payload = struct.pack("!II", seq, int(ts * 1000)) + (b"G" * 80)
        add(ts, _udp("192.168.1.10", "203.0.113.45", 51420, 27015, payload))
    # ICMP Fragmentation Needed (MTU Blackhole, Next-Hop MTU=1400)
    add(ts + 0.050, _icmp("203.0.113.1", "192.168.1.10", 3, 4, struct.pack("!HH", 0, 1400), b"MTU_EXCEEDED", _MAC_ROUTER, _MAC_PC))
    # ICMP Port Unreachable (closed UDP port)
    add(ts + 0.110, _icmp("203.0.113.45", "192.168.1.10", 3, 3, b"\x00\x00\x00\x00", b"PORT_CLOSED", _MAC_ROUTER, _MAC_PC))
    # Normal Ping Echo Request/Reply
    add(ts + 0.200, _icmp("192.168.1.10", "1.1.1.1", 8, 0), "PING.EXE", 3102)
    add(ts + 0.214, _icmp("1.1.1.1", "192.168.1.10", 0, 0, src_mac=_MAC_ROUTER, dst_mac=_MAC_PC), "PING.EXE", 3102)
    return pkts


def build_smb_windows_sample() -> list[RawPacket]:
    t0 = 1733000600.0
    pkts: list[RawPacket] = []

    def add(dt: float, raw: bytes, proc: str = "explorer.exe", pid: int = 3400, drop: str = "") -> None:
        pkts.append(RawPacket(t0 + dt, raw, len(raw), 1, drop_reason=drop, process_pid=pid, process_name=proc))

    # SMB2 Negotiate + Create + Slow Read (640ms) + Access Denied
    add(0.000, _tcp("192.168.1.10", "192.168.1.200", 57100, 445, TCP_PSH | TCP_ACK, seq=10, ack=10, payload=_smb2_pkt(0x0000, 1, False)))
    add(0.008, _tcp("192.168.1.200", "192.168.1.10", 445, 57100, TCP_PSH | TCP_ACK, seq=10, ack=80, payload=_smb2_pkt(0x0000, 1, True, 0), src_mac=_MAC_NAS, dst_mac=_MAC_PC))
    add(0.040, _tcp("192.168.1.10", "192.168.1.200", 57100, 445, TCP_PSH | TCP_ACK, seq=80, ack=80, payload=_smb2_pkt(0x0008, 2, False)))
    add(0.680, _tcp("192.168.1.200", "192.168.1.10", 445, 57100, TCP_PSH | TCP_ACK, seq=80, ack=150, payload=_smb2_pkt(0x0008, 2, True, 0), src_mac=_MAC_NAS, dst_mac=_MAC_PC))
    add(0.750, _tcp("192.168.1.10", "192.168.1.200", 57100, 445, TCP_PSH | TCP_ACK, seq=150, ack=150, payload=_smb2_pkt(0x0005, 3, False)))
    add(0.762, _tcp("192.168.1.200", "192.168.1.10", 445, 57100, TCP_PSH | TCP_ACK, seq=150, ack=220, payload=_smb2_pkt(0x0005, 3, True, 0xC0000022), src_mac=_MAC_NAS, dst_mac=_MAC_PC))
    # Legacy SMBv1 probe
    add(0.820, _tcp("192.168.1.201", "192.168.1.10", 49111, 445, TCP_PSH | TCP_ACK, seq=1, ack=1, payload=_smb1_pkt(), src_mac=_MAC_ROGUE, dst_mac=_MAC_PC), "System (Kernel)", 4)
    # LAN background chatter (mDNS + SSDP) so user can test "Hide LAN Background Chatter"
    add(0.900, _udp("192.168.1.200", "224.0.0.251", 5353, 5353, _dns_query(0, "_smb._tcp.local", 12), _MAC_NAS, _MAC_BCAST), "", -1)
    add(0.950, _udp("192.168.1.1", "239.255.255.250", 1900, 1900, b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\n\r\n", _MAC_ROUTER, _MAC_BCAST), "", -1)
    # Simulated Windows PktMon WFP Firewall Drop!
    add(1.050, _tcp("192.168.1.10", "198.51.100.99", 57200, 4444, TCP_SYN, seq=500), "UnknownApp.exe", 6112, drop="PktMon DropReason: WFP Firewall Block (Outbound Rule)")
    return pkts


def build_vpn_stun_ntp_sample() -> list[RawPacket]:
    """Gaming/Home PC trace with Discord STUN, WireGuard VPN, NTP clock sync, and IGMP."""
    t0 = 1733000700.0
    pkts: list[RawPacket] = []

    def add(dt: float, raw: bytes, proc: str = "Discord.exe", pid: int = 5120) -> None:
        pkts.append(RawPacket(t0 + dt, raw, len(raw), 1, process_pid=pid, process_name=proc))

    # 1. STUN Binding Request + Success Response with XOR-MAPPED-ADDRESS (203.0.113.88:55123)
    stun_req = struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, b"\x01" * 12)
    xport = 55123 ^ 0x2112
    xip = struct.unpack("!I", socket.inet_aton("203.0.113.88"))[0] ^ 0x2112A442
    xor_attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, xport, xip)
    stun_res = struct.pack("!HHI12s", 0x0101, len(xor_attr), 0x2112A442, b"\x01" * 12) + xor_attr
    add(0.000, _udp("192.168.1.10", "162.159.130.233", 55123, 3478, stun_req))
    add(0.024, _udp("162.159.130.233", "192.168.1.10", 3478, 55123, stun_res, _MAC_ROUTER, _MAC_PC))

    # 2. WireGuard VPN Handshake Initiation + Response + Transport Data
    wg_init = b"\x01\x00\x00\x00" + (b"\x55" * 144)
    wg_resp = b"\x02\x00\x00\x00" + (b"\x66" * 88)
    wg_data = b"\x04\x00\x00\x00" + (b"\x77" * 128)
    add(0.100, _udp("192.168.1.10", "198.51.100.200", 51820, 51820, wg_init), "wireguard.exe", 2048)
    add(0.132, _udp("198.51.100.200", "192.168.1.10", 51820, 51820, wg_resp, _MAC_ROUTER, _MAC_PC), "wireguard.exe", 2048)
    add(0.150, _udp("192.168.1.10", "198.51.100.200", 51820, 51820, wg_data), "wireguard.exe", 2048)

    # 3. NTPv4 Windows Time Sync
    ntp_cli = bytes([0x23, 0, 6, 0xEC]) + (b"\x00" * 44)
    ntp_srv = bytes([0x24, 2, 6, 0xEC]) + (b"\x00" * 44)
    add(0.300, _udp("192.168.1.10", "216.239.35.0", 59123, 123, ntp_cli), "svchost.exe", 1120)
    add(0.319, _udp("216.239.35.0", "192.168.1.10", 123, 59123, ntp_srv, _MAC_ROUTER, _MAC_PC), "svchost.exe", 1120)

    # 4. IGMPv2 Multicast Join
    igmp_join = struct.pack("!BBH4s", 0x16, 0, 0, socket.inet_aton("239.255.255.250"))
    add(0.450, _eth(_MAC_BCAST, _MAC_PC, 0x0800, _ipv4("192.168.1.10", "239.255.255.250", 2, igmp_join, ttl=1)), "System (Kernel)", 4)
    return pkts


def build_security_audit_sample() -> list[RawPacket]:
    """Security audit trace: TCP Port Scan (18 ports), Legacy TLS 1.0, and Rogue DHCP Server."""
    t0 = 1733000800.0
    pkts: list[RawPacket] = []

    def add(dt: float, raw: bytes, proc: str = "", pid: int = -1) -> None:
        pkts.append(RawPacket(t0 + dt, raw, len(raw), 1, process_pid=pid, process_name=proc))

    # 1. TCP Port Scan from 192.168.1.99 scanning 18 ports
    for idx, port in enumerate((21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5900, 8080, 8443)):
        add(idx * 0.005, _tcp("192.168.1.99", "192.168.1.10", 44000 + idx, port, TCP_SYN, seq=100 + idx, src_mac=_MAC_ROGUE, dst_mac=_MAC_PC))

    # 2. Legacy TLS 1.0 ClientHello
    add(0.250, _tcp("192.168.1.10", "198.51.100.50", 58001, 443, TCP_PSH | TCP_ACK, seq=10, ack=10, payload=_tls_client_hello("legacy-app.local", 0x0301)), "OldClient.exe", 7700)

    # 3. Rogue DHCP Server conflict (two servers offering leases!)
    add(0.400, _udp("0.0.0.0", "255.255.255.255", 68, 67, _dhcp_pkt(1, 0xCCDD0011), _MAC_PC, _MAC_BCAST))
    add(0.420, _udp("192.168.1.1", "255.255.255.255", 67, 68, _dhcp_pkt(2, 0xCCDD0011, "192.168.1.60", "192.168.1.1"), _MAC_ROUTER, _MAC_BCAST))
    add(0.435, _udp("192.168.1.254", "255.255.255.255", 67, 68, _dhcp_pkt(2, 0xCCDD0011, "192.168.1.210", "192.168.1.254"), _MAC_ROGUE, _MAC_BCAST))
    return pkts


def build_all_in_one_sample() -> list[RawPacket]:
    """Combined realistic workstation trace containing DNS, TCP, HTTP, TLS, DHCP/ARP, Gaming, and SMB."""
    combined: list[RawPacket] = []
    offset = 0.0
    for builder in (
        build_dns_sample,
        build_tcp_sample,
        build_http_sample,
        build_tls_sample,
        build_dhcp_arp_sample,
        build_gaming_udp_sample,
        build_smb_windows_sample,
    ):
        chunk = builder()
        if not chunk:
            continue
        base = chunk[0].timestamp
        for p in chunk:
            p.timestamp = 1733001000.0 + offset + (p.timestamp - base)
            combined.append(p)
        offset += (chunk[-1].timestamp - chunk[0].timestamp) + 0.5
    return combined


SAMPLE_TRACES: tuple[SampleTraceSpec, ...] = (
    SampleTraceSpec(
        id="all_in_one",
        title="Complete Windows PC Troubleshooting Showcase (All Scenarios)",
        category="Recommended Start",
        description="A full multi-protocol trace combining DNS errors, TCP packet loss, HTTP 500, expired TLS cert, ARP IP conflict, gaming UDP jitter, SMB2 slowness, and a Windows Firewall drop.",
        what_you_will_see="Ideal first click! Populates every tab (Packets, Findings, Streams, Statistics, Export HTTP Objects) at once.",
        suggested_filters=("problems", "errors", "slow", "tls.handshake.sni", "pktmon.drop"),
        builder=build_all_in_one_sample,
    ),
    SampleTraceSpec(
        id="dns_issues",
        title="DNS Failures, Slow Lookups & LLMNR Fallback",
        category="DNS",
        description="Shows normal DNS vs NXDOMAIN, SERVFAIL, an 860ms slow lookup, an unanswered DNS timeout, and Windows LLMNR fallback.",
        what_you_will_see="Learn how to spot why websites stall or fail to resolve.",
        suggested_filters=("dns.failed", "dns.slow", 'dns.qry.name contains "broken"'),
        builder=build_dns_sample,
    ),
    SampleTraceSpec(
        id="tcp_loss",
        title="TCP Retransmissions, Zero Window & RDP Reset",
        category="TCP",
        description="Captures 3 Duplicate ACKs triggering Fast Retransmission, an RTO retransmit, a 1.2s Zero Window buffer stall, and a refused RDP (3389) SYN->RST.",
        what_you_will_see="Classic packet-loss and port-blocked signatures.",
        suggested_filters=("tcp.retrans", "tcp.zero_window", "tcp.resets", "tcp.port == 3389"),
        builder=build_tcp_sample,
    ),
    SampleTraceSpec(
        id="http_api",
        title="HTTP 404/500 Errors, Slow API & Exportable Objects",
        category="HTTP",
        description="Unencrypted HTTP requests including a 1.84s slow JSON API, a 404 Not Found, a 500 Server Error with Basic Auth, and extractable HTML/JSON payloads.",
        what_you_will_see="Try 'Follow Stream' and 'Export HTTP Objects' on this trace.",
        suggested_filters=("http.errors", "http.slow", 'http.request.method == "POST"'),
        builder=build_http_sample,
    ),
    SampleTraceSpec(
        id="tls_sni",
        title="HTTPS / TLS Handshake, SNI & Expired Certificate Alert",
        category="TLS / HTTPS",
        description="Compares a clean HTTPS handshake to store.steampowered.com against a failing TLS connection aborted by a fatal certificate_expired alert.",
        what_you_will_see="See how to inspect HTTPS destinations via SNI without decrypting traffic.",
        suggested_filters=("tls.handshake.sni", "tls.alerts", "tls.handshakes"),
        builder=build_tls_sample,
    ),
    SampleTraceSpec(
        id="dhcp_arp",
        title="DHCP Lease (DORA), ARP IP Conflict & APIPA (169.254.x.x)",
        category="LAN / DHCP",
        description="Full router DHCP Discover/Offer/Request/ACK followed by a rogue device claiming the exact same IP address and an APIPA link-local fallback.",
        what_you_will_see="Spot duplicate IP conflicts and failed DHCP leases immediately.",
        suggested_filters=("dhcp", "arp", "arp.duplicate-address-detected"),
        builder=build_dhcp_arp_sample,
    ),
    SampleTraceSpec(
        id="gaming_udp",
        title="Gaming / VoIP UDP Jitter Spike & ICMP MTU Blackhole",
        category="Gaming / UDP",
        description="60Hz UDP game stream hitting a 145ms jitter spike, an ICMP Fragmentation Needed (MTU=1400) router error, and an ICMP Port Unreachable.",
        what_you_will_see="Diagnose game rubber-banding, Discord cutouts, and VPN MTU blackholes.",
        suggested_filters=("udp.port == 27015", "icmp.type == 3 && icmp.code == 4", "errors"),
        builder=build_gaming_udp_sample,
    ),
    SampleTraceSpec(
        id="nas_smb",
        title="Home NAS SMB2 Slowdown, Access Denied & Windows Firewall Drop",
        category="Windows / SMB",
        description="Local NAS file share with a 640ms read stall, STATUS_ACCESS_DENIED, legacy SMBv1 probe, mDNS/SSDP LAN noise, and a PktMon WFP Firewall drop.",
        what_you_will_see="Test 'Hide LAN Background Chatter' and inspect Windows PktMon drop diagnostics.",
        suggested_filters=("smb2", "smb2.time > 0.25", "pktmon.drop", "!broadcast && !multicast"),
        builder=build_smb_windows_sample,
    ),
    SampleTraceSpec(
        id="vpn_stun_ntp",
        title="WireGuard VPN, Discord STUN NAT, NTP Clock Sync & IGMP",
        category="VPN / Real-Time",
        description="Shows Discord STUN NAT mapping (XOR-MAPPED-ADDRESS), WireGuard VPN handshake & tunnel data, Windows NTPv4 clock sync, and IGMP multicast.",
        what_you_will_see="Inspect NAT traversal, VPN handshakes, and time sync packets.",
        suggested_filters=("udp.port == 3478", "udp.port == 51820", "udp.port == 123"),
        builder=build_vpn_stun_ntp_sample,
    ),
    SampleTraceSpec(
        id="security_audit",
        title="LAN Security Audit: Port Scan, Legacy TLS 1.0 & Rogue DHCP",
        category="Security",
        description="Simulates a 18-port TCP SYN scan from a rogue device, a deprecated TLS 1.0 handshake, and two conflicting DHCP servers on the same LAN.",
        what_you_will_see="Triggers automated Security & DHCP Rogue Server findings.",
        suggested_filters=("problems", "tcp.handshakes", "tls", 'dhcp.type == "Offer"'),
        builder=build_security_audit_sample,
    ),
)
