"""DNS & Privacy Pro — Qt-free engine for standalone Windows 10/11 clients.

Provides:
- Curated DNS & DoH presets (Cloudflare, Cloudflare Malware, Quad9, Google,
  AdGuard, Control D, OpenDNS, Automatic DHCP)
- Active network adapter & current DNS discovery via ``netsh``
- One-click DNS preset application + Windows 11 DoH encryption registration
- DNS cache flush via ``ipconfig /flushdns``
- Windows DoH server enumeration and live HTTPS JSON DoH probing
- DNS record inspection (``nslookup``) and 6-resolver parallel propagation check
- Ad/telemetry sinkhole verification and DNS hijack detection (local vs DoH)
- RDAP IP/domain ownership lookup via ``https://rdap.org``
- LLMNR multicast name-resolution policy read/write via ``winreg``
- JSON export and restore of adapter DNS configurations

Strictly Qt-free, SAC-safe, and ConstrainedLanguage-safe.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import logging
import re
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_VALID_RECORD_TYPES = frozenset({
    "A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA", "PTR", "SRV", "CAA", "ANY",
})
_DOMAIN_SAFE_RE = re.compile(r"^[A-Za-z0-9._:-]+$")

_LLMNR_KEY_PATH = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
_LLMNR_VALUE_NAME = "EnableMulticast"

SINKHOLE_TEST_DOMAINS: Tuple[str, ...] = (
    "doubleclick.net",
    "pagead2.googlesyndication.com",
    "ads.google.com",
    "telemetry.microsoft.com",
    "analytics.google.com",
)

PROPAGATION_RESOLVERS: Tuple[Tuple[str, str], ...] = (
    ("System", ""),
    ("Cloudflare", "1.1.1.1"),
    ("Google", "8.8.8.8"),
    ("Quad9", "9.9.9.9"),
    ("AdGuard", "94.140.14.14"),
    ("OpenDNS", "208.67.222.222"),
)

_SINKHOLE_IPS = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1"})


@dataclass(frozen=True)
class DnsPreset:
    """A curated DNS resolver preset with optional Windows 11 DoH template."""

    id: str
    name: str
    primary: str
    secondary: str
    doh_template: str
    category: str
    description: str


DNS_PRESETS: List[DnsPreset] = [
    DnsPreset(
        id="cloudflare",
        name="Cloudflare",
        primary="1.1.1.1",
        secondary="1.0.0.1",
        doh_template="https://cloudflare-dns.com/dns-query",
        category="Fast & Privacy",
        description="Low-latency global anycast DNS with strict no-logging policy.",
    ),
    DnsPreset(
        id="cloudflare_malware",
        name="Cloudflare Malware",
        primary="1.1.1.2",
        secondary="1.0.0.2",
        doh_template="https://security.cloudflare-dns.com/dns-query",
        category="Security",
        description="Cloudflare DNS with built-in malware and phishing blocking.",
    ),
    DnsPreset(
        id="quad9",
        name="Quad9",
        primary="9.9.9.9",
        secondary="149.112.112.112",
        doh_template="https://dns.quad9.net/dns-query",
        category="Security",
        description="Threat-blocking DNS operated under Swiss privacy protections.",
    ),
    DnsPreset(
        id="google",
        name="Google Public DNS",
        primary="8.8.8.8",
        secondary="8.8.4.4",
        doh_template="https://dns.google/dns-query",
        category="Standard",
        description="High-availability global DNS with DNSSEC validation.",
    ),
    DnsPreset(
        id="adguard",
        name="AdGuard DNS",
        primary="94.140.14.14",
        secondary="94.140.15.15",
        doh_template="https://dns.adguard-dns.com/dns-query",
        category="Ad & Tracker Blocking",
        description="Blocks ads, trackers, and analytics domains at the DNS layer.",
    ),
    DnsPreset(
        id="controld",
        name="Control D",
        primary="76.76.2.0",
        secondary="76.76.10.0",
        doh_template="https://freedns.controld.com/p0",
        category="Privacy",
        description="Zero-logging independent DNS resolver.",
    ),
    DnsPreset(
        id="opendns",
        name="OpenDNS Home",
        primary="208.67.222.222",
        secondary="208.67.220.220",
        doh_template="https://doh.opendns.com/dns-query",
        category="Security",
        description="Cisco OpenDNS with phishing protection and high uptime.",
    ),
    DnsPreset(
        id="dhcp",
        name="Automatic (DHCP)",
        primary="",
        secondary="",
        doh_template="",
        category="Default",
        description="Restore automatic DNS assignment from your router or ISP.",
    ),
]


def get_preset_by_id(preset_id: str) -> Optional[DnsPreset]:
    """Return the matching ``DnsPreset`` or ``None``."""
    for preset in DNS_PRESETS:
        if preset.id == preset_id:
            return preset
    return None


def _run_cmd(args: List[str], timeout: float = 10.0) -> Tuple[int, str, str]:
    """Run a native command without spawning a console window."""
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", f"Command timed out after {timeout:.0f}s."
    except FileNotFoundError:
        return -1, "", f"Executable not found: {args[0]}"
    except OSError as exc:
        return -1, "", str(exc)


def _is_valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def _looks_like_elevation_error(text: str) -> bool:
    low = text.lower()
    return (
        "requires elevation" in low
        or "access is denied" in low
        or "run as administrator" in low
    )


# ---------------------------------------------------------------------------
# 2. Active adapters & current DNS
# ---------------------------------------------------------------------------

def list_active_adapters() -> List[dict]:
    """List active IPv4 network adapters with IP address and DNS servers.

    Uses ``netsh interface ipv4 show config`` (native, unelevated, fast).
    Returns a list of dicts:
        ``{"name": str, "ip": str, "dns_servers": List[str], "dhcp_dns": bool}``
    """
    rc, stdout, stderr = _run_cmd(
        ["netsh.exe", "interface", "ipv4", "show", "config"],
        timeout=8.0,
    )
    if rc != 0 or not stdout.strip():
        logger.debug("netsh ipv4 show config failed (rc=%s): %s", rc, stderr)
        return []
    return _parse_netsh_ipv4_config(stdout)


def _parse_netsh_ipv4_config(output: str) -> List[dict]:
    """Parse ``netsh interface ipv4 show config`` output into adapter dicts."""
    adapters: List[dict] = []
    current: Optional[dict] = None
    in_dns_section = False

    header_re = re.compile(r'Configuration for interface\s+"([^"]+)"', re.IGNORECASE)

    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()

        m = header_re.search(stripped)
        if m:
            if current is not None:
                adapters.append(current)
            current = {
                "name": m.group(1),
                "ip": "",
                "dns_servers": [],
                "dhcp_dns": True,
            }
            in_dns_section = False
            continue

        if current is None or not stripped:
            in_dns_section = False
            continue

        low = stripped.lower()
        if low.startswith("ip address:"):
            in_dns_section = False
            ips = [ip for ip in _IPV4_RE.findall(stripped) if _is_valid_ipv4(ip)]
            if ips and not current["ip"]:
                current["ip"] = ips[0]
            continue

        if "dns servers configured through dhcp" in low:
            current["dhcp_dns"] = True
            in_dns_section = True
            for ip in _IPV4_RE.findall(stripped):
                if _is_valid_ipv4(ip) and ip not in current["dns_servers"]:
                    current["dns_servers"].append(ip)
            continue

        if "statically configured dns servers" in low:
            current["dhcp_dns"] = False
            in_dns_section = True
            for ip in _IPV4_RE.findall(stripped):
                if _is_valid_ipv4(ip) and ip not in current["dns_servers"]:
                    current["dns_servers"].append(ip)
            continue

        if in_dns_section:
            if ":" in stripped and not _IPV4_RE.fullmatch(stripped):
                in_dns_section = False
            else:
                for ip in _IPV4_RE.findall(stripped):
                    if _is_valid_ipv4(ip) and ip not in current["dns_servers"]:
                        current["dns_servers"].append(ip)

    if current is not None:
        adapters.append(current)

    # Keep only active non-loopback adapters that have an IPv4 address.
    active = [
        a for a in adapters
        if a["ip"]
        and not a["ip"].startswith("127.")
        and "loopback" not in a["name"].lower()
    ]
    return active


# ---------------------------------------------------------------------------
# 3. Apply DNS preset & flush DNS
# ---------------------------------------------------------------------------

def apply_dns_preset(
    interface_name: str,
    preset: DnsPreset,
    enable_doh: bool = True,
) -> Tuple[bool, str]:
    """Apply a ``DnsPreset`` to ``interface_name`` via ``netsh``.

    When ``enable_doh`` is True and the preset specifies a ``doh_template``,
    also registers Windows 11 DoH encryption templates via
    ``netsh dns add encryption``.
    """
    iface = (interface_name or "").strip()
    if not iface:
        return False, "No network adapter selected."

    if preset.id == "dhcp" or not preset.primary:
        rc, out, err = _run_cmd([
            "netsh.exe", "interface", "ip", "set", "dns",
            f"name={iface}", "source=dhcp",
        ])
        combined = (out + "\n" + err).strip()
        if rc != 0:
            if _looks_like_elevation_error(combined):
                return False, "Administrator privileges are required to change DNS settings."
            return False, combined or f"Failed to restore DHCP DNS on '{iface}'."
        return True, f"Restored automatic (DHCP) DNS on '{iface}'."

    if not _is_valid_ipv4(preset.primary):
        return False, f"Invalid primary DNS address: {preset.primary!r}"
    if preset.secondary and not _is_valid_ipv4(preset.secondary):
        return False, f"Invalid secondary DNS address: {preset.secondary!r}"

    rc, out, err = _run_cmd([
        "netsh.exe", "interface", "ip", "set", "dns",
        f"name={iface}", "source=static",
        f"address={preset.primary}", "validate=no",
    ])
    combined = (out + "\n" + err).strip()
    if rc != 0:
        if _looks_like_elevation_error(combined):
            return False, "Administrator privileges are required to change DNS settings."
        return False, combined or f"Failed to set primary DNS {preset.primary} on '{iface}'."

    if preset.secondary:
        rc2, out2, err2 = _run_cmd([
            "netsh.exe", "interface", "ip", "add", "dns",
            f"name={iface}", f"address={preset.secondary}",
            "index=2", "validate=no",
        ])
        if rc2 != 0:
            msg2 = (out2 + "\n" + err2).strip()
            logger.warning("Failed to add secondary DNS %s: %s", preset.secondary, msg2)

    doh_note = ""
    if enable_doh and preset.doh_template:
        doh_ok_count = 0
        doh_targets = [ip for ip in (preset.primary, preset.secondary) if ip]
        for server_ip in doh_targets:
            drc, dout, derr = _run_cmd([
                "netsh.exe", "dns", "add", "encryption",
                f"server={server_ip}",
                f"dohtemplate={preset.doh_template}",
                "autoupgrade=yes",
                "udpfallback=no",
            ])
            dtxt = (dout + " " + derr).lower()
            if drc == 0 or "already exists" in dtxt:
                doh_ok_count += 1
        if doh_ok_count == len(doh_targets):
            doh_note = " (DoH enabled)"
        elif doh_ok_count > 0:
            doh_note = " (DoH partially configured)"
        else:
            doh_note = " (DoH not supported or skipped)"

    servers = preset.primary + (f", {preset.secondary}" if preset.secondary else "")
    return True, f"Applied {preset.name} ({servers}) to '{iface}'{doh_note}."


def flush_dns() -> Tuple[bool, str]:
    """Flush the local Windows DNS resolver cache."""
    rc, out, err = _run_cmd(["ipconfig.exe", "/flushdns"], timeout=8.0)
    combined = (out + "\n" + err).strip()
    if rc == 0:
        return True, combined or "Successfully flushed the DNS Resolver Cache."
    return False, combined or "Failed to flush DNS cache."


# ---------------------------------------------------------------------------
# 4. DoH server listing & live HTTPS DoH test
# ---------------------------------------------------------------------------

def list_doh_servers() -> Tuple[bool, List[dict], str]:
    """List Windows DNS-over-HTTPS encryption entries via ``netsh dns show encryption``."""
    rc, out, err = _run_cmd(["netsh.exe", "dns", "show", "encryption"], timeout=8.0)
    combined = (out + "\n" + err).strip()
    if rc != 0:
        return False, [], combined or "DoH encryption table is unavailable on this Windows build."
    entries = _parse_doh_encryption_output(out)
    return True, entries, f"{len(entries)} DoH server(s) configured."


def _parse_doh_encryption_output(output: str) -> List[dict]:
    """Parse ``netsh dns show encryption`` text into structured dicts."""
    entries: List[dict] = []
    current: Optional[dict] = None

    server_re = re.compile(r"Encryption settings for\s+(\S+)", re.IGNORECASE)

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        m = server_re.search(line)
        if m:
            if current is not None:
                entries.append(current)
            current = {
                "server": m.group(1).rstrip(":"),
                "doh_template": "",
                "auto_upgrade": "",
                "udp_fallback": "",
            }
            continue

        if current is None or ":" not in line:
            continue

        key, _, val = line.partition(":")
        k = key.strip().lower()
        v = val.strip()
        if "template" in k:
            current["doh_template"] = v
        elif "auto-upgrade" in k or "autoupgrade" in k:
            current["auto_upgrade"] = v
        elif "udp-fallback" in k or "udpfallback" in k:
            current["udp_fallback"] = v

    if current is not None:
        entries.append(current)
    return entries


def test_doh_url(
    url: str,
    domain: str = "example.com",
    timeout: float = 5.0,
) -> Tuple[bool, Optional[float], str]:
    """Probe a DoH endpoint using RFC 8484 JSON (``application/dns-json``).

    Returns ``(ok, rtt_ms, detail_message)``.
    """
    clean_url = (url or "").strip()
    clean_domain = (domain or "example.com").strip()
    if not clean_url.startswith("https://"):
        return False, None, "DoH URL must start with https://"
    if not clean_domain or not _DOMAIN_SAFE_RE.match(clean_domain):
        return False, None, f"Invalid domain: {clean_domain!r}"

    sep = "&" if "?" in clean_url else "?"
    query_url = (
        f"{clean_url}{sep}name={urllib.parse.quote(clean_domain)}&type=A"
    )
    req = urllib.request.Request(
        query_url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "WinClientTool-DNS/1.0",
        },
    )

    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    except urllib.error.HTTPError as exc:
        return False, None, f"HTTP {exc.code}: {exc.reason}"
    except urllib.error.URLError as exc:
        return False, None, f"Connection failed: {exc.reason}"
    except Exception as exc:
        return False, None, str(exc)

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return False, rtt_ms, "Endpoint responded, but did not return valid DNS JSON."

    status = payload.get("Status")
    answers = [
        str(a.get("data", ""))
        for a in payload.get("Answer", [])
        if isinstance(a, dict) and a.get("data")
    ]
    if status == 0 and answers:
        return True, rtt_ms, f"{clean_domain} -> {', '.join(answers[:4])} ({rtt_ms:.1f} ms)"
    if status == 0:
        return True, rtt_ms, f"NOERROR (no A records) in {rtt_ms:.1f} ms"
    return False, rtt_ms, f"DNS status code {status} in {rtt_ms:.1f} ms"


def _doh_query_ips(
    url: str,
    domain: str,
    timeout: float = 5.0,
) -> Tuple[bool, List[str], str]:
    """Query a DoH JSON endpoint and return ``(ok, ipv4_list, error)``."""
    sep = "&" if "?" in url else "?"
    query_url = f"{url}{sep}name={urllib.parse.quote(domain)}&type=A"
    req = urllib.request.Request(
        query_url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "WinClientTool-DNS/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        ips = [
            str(a.get("data", ""))
            for a in payload.get("Answer", [])
            if isinstance(a, dict) and _is_valid_ipv4(str(a.get("data", "")))
        ]
        return True, ips, ""
    except Exception as exc:
        return False, [], str(exc)


# ---------------------------------------------------------------------------
# 5. DNS record lookup (nslookup)
# ---------------------------------------------------------------------------

def dns_record_lookup(
    domain: str,
    record_type: str = "A",
    server: str = "",
) -> Tuple[bool, str, float]:
    """Run ``nslookup -type=<record_type> <domain> [server]`` and measure elapsed ms.

    Returns ``(ok, output_text, elapsed_ms)``.
    """
    clean_domain = (domain or "").strip()
    if not clean_domain or clean_domain.startswith("-") or not _DOMAIN_SAFE_RE.match(clean_domain):
        return False, f"Invalid domain or address: {domain!r}", 0.0

    rtype = (record_type or "A").strip().upper()
    if rtype not in _VALID_RECORD_TYPES:
        return False, f"Unsupported record type: {record_type!r}", 0.0

    cmd = ["nslookup.exe", f"-type={rtype}", clean_domain]
    clean_server = (server or "").strip()
    if clean_server:
        if clean_server.startswith("-") or not _DOMAIN_SAFE_RE.match(clean_server):
            return False, f"Invalid DNS server: {server!r}", 0.0
        cmd.append(clean_server)

    t0 = time.perf_counter()
    rc, out, err = _run_cmd(cmd, timeout=10.0)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    combined = "\n".join(part for part in (out.strip(), err.strip()) if part).strip()
    low = combined.lower()
    failed = (
        rc != 0
        or "can't find" in low
        or "timed out" in low
        or "non-existent domain" in low
        or "no response from server" in low
    )
    return (not failed), combined or "No output from nslookup.", elapsed_ms


def _extract_nslookup_answers(output: str, record_type: str) -> List[str]:
    """Extract human-readable answer values from ``nslookup`` output."""
    answers: List[str] = []
    # Skip the initial "Server: ... / Address: ..." resolver header block.
    lines = output.splitlines()
    past_header = False
    in_addresses_block = False

    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        low = line.lower()

        if not past_header:
            if low.startswith("server:") or low.startswith("address:"):
                continue
            if low.startswith("non-authoritative answer"):
                past_header = True
                continue
            if low.startswith("name:") or "=" in line:
                past_header = True

        if not past_header:
            continue

        if low.startswith("addresses:"):
            in_addresses_block = True
            val = line.split(":", 1)[1].strip()
            if val:
                answers.append(val)
            continue

        if low.startswith("address:"):
            in_addresses_block = False
            val = line.split(":", 1)[1].strip()
            if val:
                answers.append(val)
            continue

        if in_addresses_block:
            if ":" in line and not _is_ipv6_like(line):
                in_addresses_block = False
            else:
                answers.append(line)
                continue

        # MX, TXT, NS, CNAME, SOA, PTR, SRV lines typically contain '='
        if "=" in line:
            rhs = line.split("=", 1)[1].strip()
            if rhs:
                answers.append(rhs)

    # Deduplicate preserving order
    seen = set()
    unique: List[str] = []
    for item in answers:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def _is_ipv6_like(text: str) -> bool:
    try:
        ipaddress.IPv6Address(text.strip())
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# 6. Parallel 6-resolver propagation check
# ---------------------------------------------------------------------------

def check_dns_propagation(domain: str, record_type: str = "A") -> List[dict]:
    """Query 6 resolvers in parallel and return propagation results.

    Each entry has keys: ``resolver``, ``ip``, ``answers``, ``rtt_ms``, ``ok``.
    """
    clean_domain = (domain or "").strip()
    rtype = (record_type or "A").strip().upper()
    if not clean_domain:
        return []

    def _probe(name: str, ip: str) -> dict:
        ok, output, rtt_ms = dns_record_lookup(clean_domain, rtype, ip)
        answers = _extract_nslookup_answers(output, rtype) if ok else []
        if not ok and not answers:
            # Keep a short diagnostic note in answers only when empty? No,
            # keep answers as List[str] of actual records and ok=False.
            answers = []
        return {
            "resolver": name,
            "ip": ip or "System",
            "answers": answers,
            "rtt_ms": rtt_ms,
            "ok": ok and bool(answers),
        }

    results: Dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(PROPAGATION_RESOLVERS)) as pool:
        future_map = {
            pool.submit(_probe, name, ip): name
            for name, ip in PROPAGATION_RESOLVERS
        }
        for fut in concurrent.futures.as_completed(future_map):
            name = future_map[fut]
            try:
                results[name] = fut.result()
            except Exception as exc:
                results[name] = {
                    "resolver": name,
                    "ip": dict(PROPAGATION_RESOLVERS).get(name, ""),
                    "answers": [],
                    "rtt_ms": 0.0,
                    "ok": False,
                    "error": str(exc),
                }

    return [results[name] for name, _ in PROPAGATION_RESOLVERS if name in results]


# ---------------------------------------------------------------------------
# 7. Sinkhole & DNS hijack audit
# ---------------------------------------------------------------------------

def _resolve_local_ips(domain: str) -> Tuple[bool, List[str], str]:
    """Resolve ``domain`` via the OS resolver; return ``(resolved, ips, error)``."""
    try:
        infos = socket.getaddrinfo(domain, None)
        ips: List[str] = []
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
        return True, ips, ""
    except socket.gaierror as exc:
        return False, [], str(exc)
    except OSError as exc:
        return False, [], str(exc)


def check_sinkhole_and_hijack() -> dict:
    """Test ad/telemetry DNS sinkholing and check for DNS hijacking.

    - Tests ``SINKHOLE_TEST_DOMAINS`` for sinkholing (``0.0.0.0``, ``127.0.0.1``,
      ``::``, ``::1``, or NXDOMAIN).
    - Compares local resolution of ``example.com`` against Cloudflare DoH
      (``https://cloudflare-dns.com/dns-query``) to detect DNS hijacking.
    - Probes a guaranteed-invalid domain to detect NXDOMAIN hijacking.
    """
    sinkhole_results: List[dict] = []
    blocked_count = 0

    for domain in SINKHOLE_TEST_DOMAINS:
        resolved, ips, err = _resolve_local_ips(domain)
        if not resolved:
            blocked = True
            status = "Blocked (NXDOMAIN / Refused)"
        elif any(ip in _SINKHOLE_IPS for ip in ips):
            blocked = True
            status = f"Sinkholed ({', '.join(ips)})"
        else:
            blocked = False
            status = f"Resolved ({', '.join(ips[:3])})"

        if blocked:
            blocked_count += 1
        sinkhole_results.append({
            "domain": domain,
            "ips": ips,
            "blocked": blocked,
            "status": status,
        })

    # Hijack check: compare local DNS vs Cloudflare DoH for example.com
    local_ok, local_all_ips, _ = _resolve_local_ips("example.com")
    local_v4 = [ip for ip in local_all_ips if _is_valid_ipv4(ip)]
    doh_ok, doh_v4, doh_err = _doh_query_ips(
        "https://cloudflare-dns.com/dns-query",
        "example.com",
        timeout=5.0,
    )

    # NXDOMAIN hijack probe (RFC 2606 .invalid TLD must never resolve)
    nx_resolved, nx_ips, _ = _resolve_local_ips("winclienttool-nxprobe.invalid")
    nxdomain_hijacked = nx_resolved and not all(ip in _SINKHOLE_IPS for ip in nx_ips)

    mismatch = bool(local_v4 and doh_v4 and set(local_v4).isdisjoint(set(doh_v4)))
    hijack_suspected = mismatch or nxdomain_hijacked

    total = len(SINKHOLE_TEST_DOMAINS)
    parts = [f"Sinkhole: {blocked_count}/{total} ad/telemetry domains blocked."]
    if hijack_suspected:
        if nxdomain_hijacked:
            parts.append("WARNING: NXDOMAIN hijacking detected (.invalid domain resolved).")
        if mismatch:
            parts.append(
                f"WARNING: Local example.com ({', '.join(local_v4)}) differs from "
                f"Cloudflare DoH ({', '.join(doh_v4)})."
            )
    elif doh_ok and local_ok:
        parts.append("No DNS hijacking detected (local DNS matches Cloudflare DoH).")
    else:
        parts.append(f"DoH comparison unavailable ({doh_err or 'no local IPv4'}).")

    return {
        "sinkhole_results": sinkhole_results,
        "blocked_count": blocked_count,
        "total_count": total,
        "sinkhole_active": blocked_count > 0,
        "hijack_domain": "example.com",
        "local_ips": local_v4,
        "doh_ips": doh_v4,
        "doh_ok": doh_ok,
        "doh_error": doh_err,
        "nxdomain_hijacked": nxdomain_hijacked,
        "hijack_suspected": hijack_suspected,
        "summary": " ".join(parts),
    }


# ---------------------------------------------------------------------------
# 8. RDAP IP / domain ownership lookup
# ---------------------------------------------------------------------------

def _extract_vcard_fn(entity: dict) -> str:
    """Pull the formatted name (``fn``) from an RDAP entity's vcardArray."""
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return ""
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
            return str(item[3]).strip()
    return ""


def rdap_lookup(query: str, timeout: float = 8.0) -> Tuple[bool, dict, str]:
    """Query ``https://rdap.org/ip/<ip>`` or ``https://rdap.org/domain/<domain>``.

    Returns ``(ok, parsed_info, error_message)``.
    """
    q = (query or "").strip()
    if not q:
        return False, {}, "Enter an IP address or domain name."

    try:
        ipaddress.ip_address(q)
        kind = "ip"
        url = f"https://rdap.org/ip/{urllib.parse.quote(q)}"
    except ValueError:
        if not _DOMAIN_SAFE_RE.match(q) or "." not in q:
            return False, {}, f"Invalid IP address or domain: {q!r}"
        kind = "domain"
        url = f"https://rdap.org/domain/{urllib.parse.quote(q.lower())}"

    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": "WinClientTool-RDAP/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return False, {}, f"RDAP HTTP {exc.code}: {exc.reason}"
    except urllib.error.URLError as exc:
        return False, {}, f"RDAP connection failed: {exc.reason}"
    except Exception as exc:
        return False, {}, str(exc)

    org = ""
    for ent in data.get("entities", []) or []:
        if not isinstance(ent, dict):
            continue
        roles = [r.lower() for r in (ent.get("roles") or [])]
        fn = _extract_vcard_fn(ent)
        if fn and any(r in roles for r in ("registrant", "registrar", "administrative", "technical")):
            org = fn
            break
        if fn and not org:
            org = fn

    events: Dict[str, str] = {}
    for ev in data.get("events", []) or []:
        if isinstance(ev, dict) and ev.get("eventAction") and ev.get("eventDate"):
            events[str(ev["eventAction"])] = str(ev["eventDate"])

    nameservers = [
        str(ns.get("ldhName", ""))
        for ns in (data.get("nameservers") or [])
        if isinstance(ns, dict) and ns.get("ldhName")
    ]

    parsed = {
        "query": q,
        "kind": kind,
        "name": str(data.get("name") or data.get("ldhName") or data.get("handle") or q),
        "handle": str(data.get("handle") or ""),
        "org": org,
        "country": str(data.get("country") or ""),
        "status": [str(s) for s in (data.get("status") or [])],
        "start_address": str(data.get("startAddress") or ""),
        "end_address": str(data.get("endAddress") or ""),
        "events": events,
        "nameservers": nameservers,
    }
    return True, parsed, ""


# ---------------------------------------------------------------------------
# 9. LLMNR policy toggle (winreg)
# ---------------------------------------------------------------------------

def get_llmnr_status() -> Optional[bool]:
    """Return True if LLMNR is enabled, False if disabled by policy, None if unreadable.

    Reads ``HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast``.
    A missing key/value means Windows default (LLMNR enabled -> ``True``).
    """
    try:
        import winreg
    except ImportError:
        return None

    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            _LLMNR_KEY_PATH,
            0,
            winreg.KEY_READ,
        ) as key:
            val, _ = winreg.QueryValueEx(key, _LLMNR_VALUE_NAME)
            return bool(int(val) != 0)
    except FileNotFoundError:
        return True
    except PermissionError:
        return None
    except OSError as exc:
        logger.debug("Unable to read LLMNR registry key: %s", exc)
        return None


def set_llmnr_enabled(enable: bool) -> Tuple[bool, str]:
    """Enable or disable LLMNR multicast resolution via Local Policy registry key."""
    try:
        import winreg
    except ImportError:
        return False, "Windows Registry API (winreg) is not available."

    dword_val = 1 if enable else 0
    try:
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            _LLMNR_KEY_PATH,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(
                key,
                _LLMNR_VALUE_NAME,
                0,
                winreg.REG_DWORD,
                dword_val,
            )
        state = "enabled" if enable else "disabled (hardened)"
        return True, f"LLMNR policy set to {state} (EnableMulticast={dword_val})."
    except PermissionError:
        return False, "Administrator privileges are required to modify LLMNR policy."
    except OSError as exc:
        return False, f"Failed to update LLMNR registry policy: {exc}"


# ---------------------------------------------------------------------------
# 10. DNS config backup & restore (JSON)
# ---------------------------------------------------------------------------

def export_dns_backup() -> str:
    """Export current active adapter DNS configurations as formatted JSON."""
    adapters = list_active_adapters()
    payload = {
        "version": 1,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "adapters": adapters,
    }
    return json.dumps(payload, indent=2)


def restore_dns_backup(json_text: str) -> Tuple[bool, str]:
    """Restore adapter DNS configurations from a JSON backup string."""
    try:
        data = json.loads(json_text)
    except json.JSONDecodeError as exc:
        return False, f"Invalid JSON backup: {exc}"

    adapters = data.get("adapters") if isinstance(data, dict) else None
    if not isinstance(adapters, list) or not adapters:
        return False, "Backup JSON contains no adapter entries."

    restored = 0
    errors: List[str] = []

    for entry in adapters:
        if not isinstance(entry, dict):
            continue
        iface = str(entry.get("name") or "").strip()
        if not iface:
            continue
        dhcp_dns = bool(entry.get("dhcp_dns", False))
        servers = [
            str(s).strip()
            for s in (entry.get("dns_servers") or [])
            if _is_valid_ipv4(str(s).strip())
        ]

        if dhcp_dns or not servers:
            rc, out, err = _run_cmd([
                "netsh.exe", "interface", "ip", "set", "dns",
                f"name={iface}", "source=dhcp",
            ])
            if rc != 0:
                msg = (out + " " + err).strip()
                errors.append(f"{iface}: {msg or 'DHCP restore failed'}")
                continue
            restored += 1
        else:
            rc, out, err = _run_cmd([
                "netsh.exe", "interface", "ip", "set", "dns",
                f"name={iface}", "source=static",
                f"address={servers[0]}", "validate=no",
            ])
            if rc != 0:
                msg = (out + " " + err).strip()
                errors.append(f"{iface}: {msg or 'static DNS restore failed'}")
                continue
            for idx, extra in enumerate(servers[1:], start=2):
                _run_cmd([
                    "netsh.exe", "interface", "ip", "add", "dns",
                    f"name={iface}", f"address={extra}",
                    f"index={idx}", "validate=no",
                ])
            restored += 1

    if errors:
        return False, f"Restored {restored} adapter(s); errors: {'; '.join(errors)}"
    return True, f"Successfully restored DNS configuration for {restored} adapter(s)."
