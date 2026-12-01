"""Comprehensive Filter Field Catalog (48+ fields), 22 Shortcut Macros, and 18 Common Trace Presets."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FieldMeta:
    name: str
    value_type: str  # "int" | "float" | "str" | "ip" | "mac" | "bool" | "protocol"
    category: str
    description: str
    operators: tuple[str, ...]
    examples: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ShortcutMacro:
    name: str
    canonical: str
    description: str
    category: str
    example: str


@dataclass(frozen=True, slots=True)
class FilterPreset:
    name: str
    expression: str
    description: str
    category: str


_INT_OPS = ("==", "!=", ">", "<", ">=", "<=", "in")
_FLOAT_OPS = ("==", "!=", ">", "<", ">=", "<=")
_STR_OPS = ("==", "!=", "contains", "matches", "in")
_IP_OPS = ("==", "!=", "in")
_BOOL_OPS = ("==", "!=")
_PROTO_OPS = ()


FILTER_FIELDS: tuple[FieldMeta, ...] = (
    # Protocols (bare presence)
    FieldMeta("tcp", "protocol", "Protocol", "Matches any TCP packet", _PROTO_OPS, ("tcp", "tcp && !tls")),
    FieldMeta("udp", "protocol", "Protocol", "Matches any UDP packet", _PROTO_OPS, ("udp", "udp && !dns")),
    FieldMeta("dns", "protocol", "Protocol", "Matches DNS domain-name queries and responses", _PROTO_OPS, ("dns", "dns && dns.flags.rcode != 0")),
    FieldMeta("http", "protocol", "Protocol", "Matches unencrypted HTTP requests and responses", _PROTO_OPS, ("http", "http.response.code >= 400")),
    FieldMeta("tls", "protocol", "Protocol", "Matches encrypted HTTPS / TLS handshakes, alerts, and data", _PROTO_OPS, ("tls", "tls.handshake.sni")),
    FieldMeta("icmp", "protocol", "Protocol", "Matches ICMPv4 pings and network error messages", _PROTO_OPS, ("icmp", "icmp.type == 3")),
    FieldMeta("icmpv6", "protocol", "Protocol", "Matches ICMPv6 pings and neighbor discovery", _PROTO_OPS, ("icmpv6",)),
    FieldMeta("arp", "protocol", "Protocol", "Matches local LAN ARP MAC-address lookups and replies", _PROTO_OPS, ("arp", "arp.opcode == 1")),
    FieldMeta("dhcp", "protocol", "Protocol", "Matches DHCP IP-lease negotiation packets", _PROTO_OPS, ("dhcp", 'dhcp.type == "NAK"')),
    FieldMeta("smb2", "protocol", "Protocol", "Matches Windows / NAS SMB1/2/3 file-sharing packets", _PROTO_OPS, ("smb2", 'smb2.nt_status != "STATUS_SUCCESS"')),
    FieldMeta("quic", "protocol", "Protocol", "Matches HTTP/3 / QUIC encrypted UDP traffic", _PROTO_OPS, ("quic", "quic && udp.port == 443")),
    FieldMeta("mdns", "protocol", "Protocol", "Matches Multicast DNS local device discovery (UDP 5353)", _PROTO_OPS, ("mdns", "!mdns")),
    FieldMeta("llmnr", "protocol", "Protocol", "Matches Windows Link-Local Multicast Name Resolution (UDP 5355)", _PROTO_OPS, ("llmnr",)),
    FieldMeta("ssdp", "protocol", "Protocol", "Matches UPnP / SSDP local device announcements (UDP 1900)", _PROTO_OPS, ("ssdp", "!ssdp")),
    FieldMeta("rdp", "protocol", "Protocol", "Matches Windows Remote Desktop Protocol traffic (port 3389)", _PROTO_OPS, ("rdp",)),
    # Frame, Time & Metadata
    FieldMeta("frame.number", "int", "Frame", "Sequential packet number in the capture (starts at 1)", _INT_OPS, ("frame.number <= 50", "frame.number == 12")),
    FieldMeta("frame.len", "int", "Frame", "Total packet size on the wire in bytes", _INT_OPS, ("frame.len > 1400", "frame.len < 100")),
    FieldMeta("frame.time_relative", "float", "Frame", "Seconds elapsed since the first packet in the capture", _FLOAT_OPS, ("frame.time_relative > 2.0",)),
    FieldMeta("frame.time_delta", "float", "Frame", "Seconds since the immediately preceding packet", _FLOAT_OPS, ("frame.time_delta > 0.25",)),
    FieldMeta("frame.time_delta_displayed", "float", "Frame", "Seconds since the previous displayed packet", _FLOAT_OPS, ("frame.time_delta_displayed > 0.5",)),
    FieldMeta("frame.marked", "bool", "Frame", "Whether you bookmarked/marked this packet (Ctrl+M)", _BOOL_OPS, ("frame.marked == 1",)),
    FieldMeta("frame.comment", "str", "Frame", "User comment attached to this packet (saved in PCAPNG)", _STR_OPS, ('frame.comment contains "spike"',)),
    FieldMeta("frame.protocols", "str", "Frame", "Colon-separated protocol stack of this packet", _STR_OPS, ('frame.protocols contains "tls"',)),
    FieldMeta("frame.info", "str", "Frame", "Text shown in the packet Info summary column", _STR_OPS, ('frame.info contains "NXDOMAIN"',)),
    # Layer 2 — Ethernet & ARP
    FieldMeta("eth.addr", "mac", "Ethernet", "Either source or destination MAC hardware address", _STR_OPS, ('eth.addr == "ff:ff:ff:ff:ff:ff"',)),
    FieldMeta("eth.src", "mac", "Ethernet", "Sender's hardware MAC address", _STR_OPS, ('eth.src contains "aa:bb:cc"',)),
    FieldMeta("eth.dst", "mac", "Ethernet", "Receiver's hardware MAC address", _STR_OPS, ('eth.dst == "ff:ff:ff:ff:ff:ff"',)),
    FieldMeta("arp.opcode", "int", "ARP", "ARP operation (1 = Request 'Who has?', 2 = Reply 'Is at')", _INT_OPS, ("arp.opcode == 1", "arp.opcode == 2")),
    FieldMeta("arp.src.proto_ipv4", "ip", "ARP", "IPv4 address claimed by the ARP sender", _IP_OPS, ("arp.src.proto_ipv4 == 192.168.1.50",)),
    FieldMeta("arp.duplicate-address-detected", "bool", "ARP", "True when two different MAC addresses claim the same IPv4", _BOOL_OPS, ("arp.duplicate-address-detected",)),
    # Layer 3 — IPv4, IPv6 & ICMP
    FieldMeta("ip.addr", "ip", "IP", "Either source or destination IPv4 address (supports CIDR subnets)", _IP_OPS, ("ip.addr == 192.168.1.0/24", "ip.addr == 1.1.1.1")),
    FieldMeta("ip.src", "ip", "IP", "Source IPv4 address (who sent the packet)", _IP_OPS, ("ip.src == 192.168.1.10",)),
    FieldMeta("ip.dst", "ip", "IP", "Destination IPv4 address (who the packet is addressed to)", _IP_OPS, ("ip.dst == 8.8.8.8",)),
    FieldMeta("ip.ttl", "int", "IP", "Time-To-Live hop counter (low values can indicate routing loops)", _INT_OPS, ("ip.ttl < 10",)),
    FieldMeta("ip.proto", "int", "IP", "IP protocol number (1=ICMP, 6=TCP, 17=UDP)", _INT_OPS, ("ip.proto == 17",)),
    FieldMeta("ipv6.addr", "ip", "IP", "Either source or destination IPv6 address", _IP_OPS, ("ipv6.addr == 2606:4700:4700::1111",)),
    FieldMeta("icmp.type", "int", "ICMP", "ICMP type (0=Ping Reply, 3=Unreachable, 8=Ping Request, 11=Time Exceeded)", _INT_OPS, ("icmp.type == 3", "icmp.type in {3 4 5 11 12}")),
    FieldMeta("icmp.code", "int", "ICMP", "ICMP sub-code (Type 3 Code 4 = Fragmentation Needed / MTU issue)", _INT_OPS, ("icmp.type == 3 && icmp.code == 4",)),
    # Layer 4 — TCP & UDP
    FieldMeta("tcp.port", "int", "TCP", "Either TCP source or destination port number", _INT_OPS, ("tcp.port == 443", "tcp.port == 445")),
    FieldMeta("tcp.srcport", "int", "TCP", "TCP source port number", _INT_OPS, ("tcp.srcport == 54321",)),
    FieldMeta("tcp.dstport", "int", "TCP", "TCP destination port number", _INT_OPS, ("tcp.dstport == 3389",)),
    FieldMeta("tcp.stream", "int", "TCP", "Unique conversation index assigned to each TCP connection", _INT_OPS, ("tcp.stream == 0",)),
    FieldMeta("tcp.flags.syn", "bool", "TCP", "SYN flag — starts a new TCP connection", _BOOL_OPS, ("tcp.flags.syn == 1", "tcp.flags.syn == 1 && tcp.flags.ack == 0")),
    FieldMeta("tcp.flags.ack", "bool", "TCP", "ACK flag — acknowledges received TCP data", _BOOL_OPS, ("tcp.flags.ack == 1",)),
    FieldMeta("tcp.flags.reset", "bool", "TCP", "RST flag — immediately aborts or refuses a TCP connection", _BOOL_OPS, ("tcp.flags.reset == 1",)),
    FieldMeta("tcp.flags.fin", "bool", "TCP", "FIN flag — gracefully closes a TCP connection", _BOOL_OPS, ("tcp.flags.fin == 1",)),
    FieldMeta("tcp.window_size", "int", "TCP", "Advertised TCP receive buffer size in bytes (0 = stalled receiver)", _INT_OPS, ("tcp.window_size == 0",)),
    FieldMeta("tcp.len", "int", "TCP", "TCP application payload length in bytes (excludes headers)", _INT_OPS, ("tcp.len > 0",)),
    FieldMeta("udp.port", "int", "UDP", "Either UDP source or destination port number", _INT_OPS, ("udp.port == 53", "udp.port == 27015")),
    FieldMeta("udp.srcport", "int", "UDP", "UDP source port number", _INT_OPS, ("udp.srcport == 5353",)),
    FieldMeta("udp.dstport", "int", "UDP", "UDP destination port number", _INT_OPS, ("udp.dstport == 53",)),
    FieldMeta("udp.stream", "int", "UDP", "Unique conversation index assigned to each UDP flow", _INT_OPS, ("udp.stream == 0",)),
    FieldMeta("udp.length", "int", "UDP", "UDP header + payload length in bytes", _INT_OPS, ("udp.length > 1200",)),
    FieldMeta("service", "str", "Simple", "IANA service name for either port (https, dns, smb, rdp, http, ntp, quic)", _STR_OPS, ('service == "https"', 'service == "dns"', 'service == "smb"')),
    # Layer 7 — DNS, HTTP, TLS, DHCP, SMB2
    FieldMeta("dns.id", "int", "DNS", "16-bit DNS transaction ID matching a query to its answer", _INT_OPS, ("dns.id == 0x1001",)),
    FieldMeta("dns.flags.response", "bool", "DNS", "0 = DNS Query (request), 1 = DNS Response (answer)", _BOOL_OPS, ("dns.flags.response == 0", "dns.flags.response == 1")),
    FieldMeta("dns.qry.name", "str", "DNS", "Domain name being looked up in a DNS query", _STR_OPS, ('dns.qry.name contains "microsoft"',)),
    FieldMeta("dns.qry.type", "str", "DNS", "DNS record type (A, AAAA, CNAME, TXT, HTTPS, PTR)", _STR_OPS, ('dns.qry.type == "A"',)),
    FieldMeta("dns.flags.rcode", "int", "DNS", "DNS response code (0=OK, 2=SERVFAIL, 3=NXDOMAIN, 5=REFUSED)", _INT_OPS, ("dns.flags.rcode != 0", "dns.flags.rcode == 3")),
    FieldMeta("dns.time", "float", "DNS", "Round-trip latency in seconds between DNS query and answer", _FLOAT_OPS, ("dns.time > 0.2",)),
    FieldMeta("http.request.method", "str", "HTTP", "HTTP verb (GET, POST, PUT, DELETE, HEAD)", _STR_OPS, ('http.request.method == "POST"',)),
    FieldMeta("http.host", "str", "HTTP", "Target website or API hostname from HTTP Host header", _STR_OPS, ('http.host contains "api"',)),
    FieldMeta("http.request.uri", "str", "HTTP", "URL path and query string requested", _STR_OPS, ('http.request.uri contains "/api"',)),
    FieldMeta("http.response.code", "int", "HTTP", "HTTP status code (200=OK, 404=Not Found, 500=Server Error)", _INT_OPS, ("http.response.code >= 400", "http.response.code >= 500")),
    FieldMeta("http.time", "float", "HTTP", "Server response time in seconds for an HTTP request", _FLOAT_OPS, ("http.time > 1.0",)),
    FieldMeta("tls.handshake.type", "int", "TLS", "TLS handshake message (1=ClientHello, 2=ServerHello, 11=Certificate)", _INT_OPS, ("tls.handshake.type == 1",)),
    FieldMeta("tls.handshake.sni", "str", "TLS", "Server Name Indication — website domain inside HTTPS connection", _STR_OPS, ('tls.handshake.sni contains "steam"',)),
    FieldMeta("tls.record.content_type", "int", "TLS", "TLS record type (21=Alert, 22=Handshake, 23=App Data)", _INT_OPS, ("tls.record.content_type == 21",)),
    FieldMeta("tls.alert_message.level", "int", "TLS", "TLS alert severity (1=Warning, 2=Fatal)", _INT_OPS, ("tls.alert_message.level == 2",)),
    FieldMeta("dhcp.type", "str", "DHCP", "DHCP message type (Discover, Offer, Request, ACK, NAK)", _STR_OPS, ('dhcp.type == "Discover"',)),
    FieldMeta("smb2.cmd", "str", "SMB", "SMB2/3 file-sharing command (Negotiate, Create, Read, Write)", _STR_OPS, ('smb2.cmd == "Read"',)),
    FieldMeta("smb2.nt_status", "str", "SMB", "SMB2 operation status (STATUS_SUCCESS, STATUS_ACCESS_DENIED, etc.)", _STR_OPS, ('smb2.nt_status != "STATUS_SUCCESS"',)),
    FieldMeta("smb2.time", "float", "SMB", "Response latency in seconds for an SMB2 file operation", _FLOAT_OPS, ("smb2.time > 0.25",)),
    # Expert, Analysis & Windows Process Attribution
    FieldMeta("tcp.analysis.retransmission", "bool", "TCP Analysis", "Packet was re-sent because the original was likely lost in transit", _BOOL_OPS, ("tcp.analysis.retransmission",)),
    FieldMeta("tcp.analysis.fast_retransmission", "bool", "TCP Analysis", "Fast retransmission triggered by 3 duplicate ACKs", _BOOL_OPS, ("tcp.analysis.fast_retransmission",)),
    FieldMeta("tcp.analysis.duplicate_ack", "bool", "TCP Analysis", "Receiver repeatedly ACKed the same byte (missing packet signal)", _BOOL_OPS, ("tcp.analysis.duplicate_ack",)),
    FieldMeta("tcp.analysis.out_of_order", "bool", "TCP Analysis", "TCP segment arrived out of sequence", _BOOL_OPS, ("tcp.analysis.out_of_order",)),
    FieldMeta("tcp.analysis.zero_window", "bool", "TCP Analysis", "Receiver advertised a 0-byte buffer (app/PC stalled)", _BOOL_OPS, ("tcp.analysis.zero_window",)),
    FieldMeta("tcp.analysis.initial_rtt", "float", "TCP Analysis", "Measured TCP 3-way handshake round-trip latency in seconds", _FLOAT_OPS, ("tcp.analysis.initial_rtt > 0.1",)),
    FieldMeta("tcp.analysis.keep_alive", "bool", "TCP Analysis", "TCP Keep-Alive probe maintaining an idle connection", _BOOL_OPS, ("tcp.analysis.keep_alive",)),
    FieldMeta("expert.severity", "str", "Expert", "Highest automated finding level (error, warning, note, chat)", _STR_OPS, ('expert.severity == "error"',)),
    FieldMeta("pktmon.drop", "bool", "Windows", "Packet was dropped inside the Windows network stack / Firewall (PktMon)", _BOOL_OPS, ("pktmon.drop",)),
    FieldMeta("process.name", "str", "Windows", "Windows executable owning this packet's socket (e.g. chrome.exe)", _STR_OPS, ('process.name contains "chrome"',)),
    FieldMeta("process.pid", "int", "Windows", "Windows Process ID (PID) owning this packet's socket", _INT_OPS, ("process.pid == 4",)),
    # Friendly parameterized field aliases
    FieldMeta("port", "int", "Shortcut", "Friendly alias: matches either TCP or UDP source/destination port", _INT_OPS, ("port == 443", "port == 53")),
    FieldMeta("host", "ip", "Shortcut", "Friendly alias: matches IPv4 or IPv6 source/destination address", _IP_OPS, ("host == 1.1.1.1", "host == 192.168.1.0/24")),
    FieldMeta("subnet", "ip", "Shortcut", "Friendly alias: matches any IPv4/IPv6 CIDR subnet", _IP_OPS, ("subnet == 192.168.1.0/24",)),
    FieldMeta("src", "ip", "Shortcut", "Friendly alias: matches source IP address", _IP_OPS, ("src == 192.168.1.10",)),
    FieldMeta("dst", "ip", "Shortcut", "Friendly alias: matches destination IP address", _IP_OPS, ("dst == 8.8.8.8",)),
    FieldMeta("proc", "str", "Shortcut", "Friendly alias: matches Windows process name (contains)", _STR_OPS, ('proc == "chrome.exe"', 'proc contains "game"')),
)

FIELD_MAP: dict[str, FieldMeta] = {f.name: f for f in FILTER_FIELDS}


SHORTCUT_MACROS: tuple[ShortcutMacro, ...] = (
    ShortcutMacro("errors", 'expert.severity == "error"', "All critical errors (TCP RST, DNS failures, HTTP 5xx, TLS fatal alerts, ICMP errors, WFP drops)", "Quick", "errors"),
    ShortcutMacro("warnings", 'expert.severity == "warning"', "All warnings (TCP retransmissions, dup ACKs, zero window, HTTP 4xx, slow responses)", "Quick", "warnings"),
    ShortcutMacro("problems", 'expert.severity == "error" || expert.severity == "warning"', "All Errors and Warnings combined", "Quick", "problems"),
    ShortcutMacro("slow", "dns.time > 0.2 || http.time > 1.0 || smb2.time > 0.25 || frame.time_delta > 0.5", "Packets with noticeably slow response times or pauses", "Quick", "slow"),
    ShortcutMacro("dns.failed", "dns.flags.rcode != 0", "DNS lookups that failed (NXDOMAIN, SERVFAIL, REFUSED)", "DNS", "dns.failed"),
    ShortcutMacro("dns.slow", "dns.time > 0.2", "DNS responses taking longer than 200 ms", "DNS", "dns.slow"),
    ShortcutMacro("tcp.resets", "tcp.flags.reset == 1", "Abruptly terminated or refused TCP connections (RST)", "TCP", "tcp.resets"),
    ShortcutMacro("tcp.retrans", "tcp.analysis.retransmission || tcp.analysis.fast_retransmission", "Retransmitted TCP packets (packet loss indicator)", "TCP", "tcp.retrans"),
    ShortcutMacro("tcp.handshakes", "tcp.flags.syn == 1", "New TCP connection attempts (SYN & SYN-ACK)", "TCP", "tcp.handshakes"),
    ShortcutMacro("tcp.zero_window", "tcp.analysis.zero_window", "TCP receive buffer full stalls (Zero Window)", "TCP", "tcp.zero_window"),
    ShortcutMacro("http.errors", "http.response.code >= 400", "Failed HTTP requests (4xx client errors & 5xx server errors)", "HTTP", "http.errors"),
    ShortcutMacro("http.slow", "http.time > 1.0", "HTTP responses taking longer than 1 second", "HTTP", "http.slow"),
    ShortcutMacro("tls.handshakes", "tls.handshake.type == 1 || tls.handshake.type == 2", "HTTPS / TLS connection setups (ClientHello & ServerHello)", "TLS", "tls.handshakes"),
    ShortcutMacro("tls.alerts", "tls.record.content_type == 21", "TLS / SSL warnings or fatal certificate/handshake errors", "TLS", "tls.alerts"),
    ShortcutMacro("local", "ip.is_private == 1", "Local LAN traffic only (RFC1918 / link-local)", "Network", "local"),
    ShortcutMacro("external", "ip.is_private == 0", "Internet / public IP traffic only", "Network", "external"),
    ShortcutMacro("broadcast", 'eth.dst == "ff:ff:ff:ff:ff:ff" || ip.dst == 255.255.255.255', "LAN broadcast chatter (ARP, DHCP, NetBIOS)", "Network", "broadcast"),
    ShortcutMacro("multicast", "ip.is_multicast == 1", "LAN multicast traffic (mDNS, SSDP, LLMNR)", "Network", "multicast"),
    ShortcutMacro("unencrypted", "http || dns", "Cleartext protocols where payloads are readable", "Security", "unencrypted"),
    ShortcutMacro("drops", "pktmon.drop", "Packets dropped by Windows Firewall / WFP (PktMon)", "Windows", "drops"),
    ShortcutMacro("keepalive", "tcp.analysis.keep_alive", "TCP Keep-Alive probes keeping idle connections alive", "TCP", "keepalive"),
    ShortcutMacro("tiny", "frame.len < 64", "Tiny packets under 64 bytes (pure ACKs, Keep-Alives, ARP)", "Quick", "tiny"),
    ShortcutMacro("jumbo", "frame.len > 1400", "Large/MTU-sized packets over 1400 bytes (bulk downloads, video, TSO)", "Quick", "jumbo"),
)

SHORTCUT_MAP: dict[str, ShortcutMacro] = {s.name: s for s in SHORTCUT_MACROS}


COMMON_TRACE_PRESETS: tuple[FilterPreset, ...] = (
    FilterPreset("All Errors & Warnings", "problems", "Instantly surface every detected network error or warning", "Diagnostics"),
    FilterPreset("Critical Errors Only", "errors", "Only critical failures (RST, DNS errors, HTTP 5xx, TLS fatal alerts, ICMP errors, WFP drops)", "Diagnostics"),
    FilterPreset("Slow Responses & Pauses", "slow", "High-latency DNS lookups, slow HTTP/SMB replies, or big timing gaps", "Performance"),
    FilterPreset("TCP Retransmissions & Loss", "tcp.analysis.retransmission || tcp.analysis.duplicate_ack || tcp.analysis.out_of_order", "Spot packet loss, Wi-Fi interference, or ISP congestion", "TCP"),
    FilterPreset("TCP Connection Resets", "tcp.flags.reset == 1", "Connections forcibly killed by a firewall, server, or crashed app", "TCP"),
    FilterPreset("New TCP Connections (SYN)", "tcp.flags.syn == 1 && tcp.flags.ack == 0", "Every outbound or inbound TCP connection attempt", "TCP"),
    FilterPreset("TCP Buffer Stalls (Zero Window)", "tcp.analysis.zero_window", "Receiver buffer full — PC, NAS, or server cannot keep up", "TCP"),
    FilterPreset("All DNS Traffic", "dns", "Every domain name lookup and answer", "DNS"),
    FilterPreset("DNS Failures (NXDOMAIN / SERVFAIL)", "dns.flags.rcode != 0", "Broken domains, ad-blocker blocks, or failing DNS servers", "DNS"),
    FilterPreset("HTTPS Websites Visited (TLS SNI)", "tls.handshake.sni", "Shows the domain name of every HTTPS connection without decrypting", "TLS"),
    FilterPreset("TLS / SSL Handshake Alerts", "tls.record.content_type == 21", "Certificate errors, expired certs, or protocol mismatches", "TLS"),
    FilterPreset("HTTP Errors (4xx & 5xx)", "http.response.code >= 400", "Broken web pages, auth errors, and server crashes", "HTTP"),
    FilterPreset("HTTP Requests Only", "http.request.method", "Clean list of all unencrypted HTTP URLs requested", "HTTP"),
    FilterPreset("DHCP & IP Assignment", "dhcp", "Troubleshoot router IP leases, renewals, and NAKs", "LAN"),
    FilterPreset("ARP & IP Conflicts", "arp", "Local MAC resolution, offline LAN hosts, and duplicate IP conflicts", "LAN"),
    FilterPreset("ICMP Pings & MTU Errors", "icmp", "Ping latency, unreachable hosts, and MTU/fragmentation blocks", "Network"),
    FilterPreset("Gaming / VoIP UDP Streams", "udp && !dns && !dhcp && !mdns && !ssdp && !quic", "Isolate real-time UDP game/voice streams from background noise", "Gaming"),
    FilterPreset("Hide LAN Background Chatter", "!arp && !mdns && !ssdp && !broadcast && !multicast", "Strip noisy local discovery packets so real app traffic stands out", "Cleanup"),
)
