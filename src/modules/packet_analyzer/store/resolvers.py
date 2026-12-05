"""Privacy-safe Passive DNS, local OUI MAC vendor, and IANA port resolvers."""
from __future__ import annotations

import ipaddress
from typing import Optional
import logging

logger = logging.getLogger(__name__)

# Common consumer/PC/router OUI prefixes (upper-case XX:XX:XX -> Vendor)
OUI_VENDORS: dict[str, str] = {
    "00:0C:29": "VMware",
    "00:15:5D": "Microsoft Hyper-V",
    "00:1A:2B": "Ayecom / Generic",
    "00:1B:21": "Intel",
    "00:1C:42": "Parallels",
    "00:25:90": "Supermicro",
    "00:50:56": "VMware",
    "00:E0:4C": "Realtek",
    "04:D4:C4": "ASUS",
    "08:00:27": "Oracle VirtualBox",
    "10:7B:44": "ASUS",
    "14:DD:A9": "ASUS",
    "18:31:BF": "ASUS",
    "1C:1B:0D": "Gigabyte",
    "24:5E:BE": "QNAP NAS",
    "2C:F0:5D": "Micro-Star (MSI)",
    "30:9C:23": "Micro-Star (MSI)",
    "3C:7C:3F": "ASUS",
    "40:8D:5C": "Gigabyte",
    "44:8A:5B": "Micro-Star (MSI)",
    "50:EB:F6": "ASUS",
    "54:04:A6": "ASUS",
    "60:45:CB": "ASUS",
    "70:85:C2": "ASRock",
    "74:D4:35": "Gigabyte",
    "78:24:AF": "ASUS",
    "80:FA:5B": "Clevo / Gaming Laptop",
    "88:D7:F6": "ASUS",
    "90:2B:34": "Gigabyte",
    "9C:6B:00": "ASRock",
    "A0:36:9F": "Intel",
    "A8:A1:59": "ASRock",
    "AC:1F:6B": "Supermicro",
    "B4:2E:99": "Gigabyte",
    "BC:5F:F4": "ASRock",
    "C8:7F:54": "ASUS",
    "D0:50:99": "ASRock",
    "D4:5D:64": "ASUS",
    "D8:BB:C1": "Micro-Star (MSI)",
    "DC:A6:32": "Raspberry Pi",
    "E0:D5:5E": "Gigabyte",
    "F0:2F:74": "ASUS",
    "F4:6D:04": "ASUS",
    "FC:34:97": "ASUS",
    # Routers / Networking / NAS / Apple
    "00:11:32": "Synology NAS",
    "00:14:22": "Dell",
    "00:1E:58": "D-Link",
    "00:24:B2": "Netgear",
    "00:26:F2": "Netgear",
    "18:E8:29": "Ubiquiti",
    "24:A4:3C": "Ubiquiti",
    "34:98:B5": "Netgear",
    "3C:22:FB": "Apple",
    "44:D9:E7": "Ubiquiti",
    "50:C7:BF": "TP-Link",
    "60:32:B1": "TP-Link",
    "68:FF:7B": "TP-Link",
    "74:AC:B9": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "80:2A:A8": "Ubiquiti",
    "98:DA:C4": "TP-Link",
    "A4:2B:B0": "TP-Link",
    "B0:BE:76": "TP-Link",
    "C0:25:E9": "TP-Link",
    "D8:0D:17": "TP-Link",
    "E4:5F:01": "Raspberry Pi",
    "F0:9F:C2": "Ubiquiti",
    "F8:E4:3B": "ASIX USB Ethernet",
    "AC:67:84": "Espressif / IoT",
    "A4:77:33": "Google Cast / Nest",
    "F4:F5:D8": "Google Cast / Nest",
    "54:60:09": "Google Cast / Nest",
    "00:17:88": "Philips Hue",
    "AA:BB:CC": "Synthetic Lab NIC",
    "DE:AD:BE": "Rogue / Unknown Device",
}

IANA_PORTS: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp-srv",
    68: "dhcp-cli",
    69: "tftp",
    80: "http",
    110: "pop3",
    123: "ntp",
    135: "msrpc",
    137: "nbns",
    138: "nbdgm",
    139: "nbssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    514: "syslog",
    587: "submission",
    636: "ldaps",
    853: "dot",
    993: "imaps",
    995: "pop3s",
    1194: "openvpn",
    1433: "mssql",
    1900: "ssdp",
    3306: "mysql",
    3389: "rdp",
    3478: "stun",
    5060: "sip",
    5353: "mdns",
    5355: "llmnr",
    5432: "postgres",
    5900: "vnc",
    5985: "winrm",
    5986: "winrm-tls",
    6379: "redis",
    7680: "win-do",
    8008: "google-cast-http",
    8009: "google-cast-tls",
    8080: "http-alt",
    8123: "home-assistant",
    8443: "https-alt",
    19302: "stun-google",
    27015: "steam-game",
    32400: "plex",
    51820: "wireguard",
}

KNOWN_DOH_SERVERS: dict[str, str] = {
    "1.1.1.1": "Cloudflare DNS",
    "1.0.0.1": "Cloudflare DNS",
    "8.8.8.8": "Google DNS",
    "8.8.4.4": "Google DNS",
    "9.9.9.9": "Quad9 DNS",
    "149.112.112.112": "Quad9 DNS",
    "208.67.222.222": "OpenDNS",
    "208.67.220.220": "OpenDNS",
}

# Well-known public cloud / CDN / gaming IPv4 prefixes (zero network lookups)
_KNOWN_CIDR_OWNERS: tuple[tuple[ipaddress.IPv4Network, str], ...] = tuple(
    (ipaddress.ip_network(cidr), label)
    for cidr, label in (
        ("1.1.1.0/24", "Cloudflare"),
        ("1.0.0.0/24", "Cloudflare"),
        ("104.16.0.0/12", "Cloudflare CDN"),
        ("162.158.0.0/15", "Cloudflare / Discord"),
        ("172.64.0.0/13", "Cloudflare CDN"),
        ("8.8.8.0/24", "Google"),
        ("8.8.4.0/24", "Google"),
        ("142.250.0.0/15", "Google / YouTube"),
        ("172.217.0.0/16", "Google / YouTube"),
        ("216.58.192.0/19", "Google / YouTube"),
        ("23.192.0.0/11", "Akamai CDN"),
        ("23.32.0.0/11", "Akamai CDN"),
        ("104.64.0.0/10", "Akamai CDN"),
        ("13.64.0.0/11", "Microsoft Azure"),
        ("20.0.0.0/11", "Microsoft Azure"),
        ("40.64.0.0/10", "Microsoft 365 / Azure"),
        ("52.96.0.0/12", "Microsoft 365"),
        ("151.101.0.0/16", "Fastly CDN"),
        ("155.133.224.0/19", "Valve / Steam"),
        ("162.254.192.0/21", "Valve / Steam"),
        ("3.0.0.0/9", "Amazon AWS"),
        ("18.128.0.0/9", "Amazon AWS"),
        ("52.0.0.0/11", "Amazon AWS"),
        ("54.64.0.0/11", "Amazon AWS"),
    )
)


class NameResolver:
    """Learns IP -> hostname passively from DNS answers and TLS SNI (zero network traffic)."""

    def __init__(self) -> None:
        self._ip_to_name: dict[str, str] = dict(KNOWN_DOH_SERVERS)

    def clear(self) -> None:
        self._ip_to_name = dict(KNOWN_DOH_SERVERS)

    def learn(self, ip: str, hostname: str) -> None:
        if ip and hostname and ip not in ("0.0.0.0", "255.255.255.255", "::"):
            self._ip_to_name[ip] = hostname

    def resolve_ip(self, ip: str) -> Optional[str]:
        hit = self._ip_to_name.get(ip)
        if hit is not None:
            return hit
        if ip and "." in ip and not ip.startswith(("10.", "192.168.", "127.", "169.254.")):
            try:
                addr = ipaddress.IPv4Address(ip)
                for net, owner in _KNOWN_CIDR_OWNERS:
                    if addr in net:
                        return owner
            except ValueError:
                logger.debug("resolve_ip: ValueError ignored", exc_info=True)
        return None

    def resolve_mac_vendor(self, mac: str) -> Optional[str]:
        if not mac or len(mac) < 8:
            return None
        prefix = mac[:8].upper()
        return OUI_VENDORS.get(prefix)

    def resolve_port(self, port: int) -> Optional[str]:
        return IANA_PORTS.get(port)

    @staticmethod
    def is_private_ip(addr: str) -> bool:
        try:
            ip = ipaddress.ip_address(addr)
            return ip.is_private or ip.is_loopback or ip.is_link_local
        except ValueError:
            return False

    @staticmethod
    def is_multicast_ip(addr: str) -> bool:
        try:
            return ipaddress.ip_address(addr).is_multicast
        except ValueError:
            return False

    @staticmethod
    def is_apipa_ip(addr: str) -> bool:
        return addr.startswith("169.254.")
