"""Gaming & Latency Lab engine — Qt-free network diagnostics for gaming PCs.

Provides:
- Multi-region gaming & DNS ping matrix with jitter and grading
- Path MTU discovery via DF-bit binary search
- Bufferbloat test (idle vs loaded latency + download throughput)
- Pure-Python RFC 5389 STUN probe + NAT / CGNAT / Double-NAT detection
- Gaming pre-flight checks (Ethernet/Wi-Fi, 100 Mbps cable warning, gateway
  latency, Delivery Optimization P2P, Xbox Live / Teredo services)
- Live MTR snapshot (tracert hop discovery + per-hop multi-round ping)

Strictly standalone Windows 10/11 client scope. Zero PyQt6 imports.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import logging
import os
import re
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

from core.system_paths import powershell_exe
from modules.network_diagnostics.ping_stats import PingStats

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000

# (display_name, region, host)
GAMING_TARGETS: List[Tuple[str, str, str]] = [
    ("Cloudflare", "Global Anycast", "1.1.1.1"),
    ("Google DNS", "Global Anycast", "8.8.8.8"),
    ("Quad9", "Global Anycast", "9.9.9.9"),
    ("Valve / Steam EU", "Europe", "155.133.248.34"),
    ("Riot EUW", "Europe West", "104.160.141.3"),
    ("AWS Frankfurt", "EU Central", "dynamodb.eu-central-1.amazonaws.com"),
    ("AWS London", "EU West", "dynamodb.eu-west-2.amazonaws.com"),
    ("Azure West Europe", "EU West", "westeurope.azure.com"),
]

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._:\-]+$")
_PING_RTT_RE = re.compile(r"(?:[=<]\s*)(\d+(?:\.\d+)?)\s*ms\b", re.IGNORECASE)
_PING_LT1_RE = re.compile(r"<\s*1\s*ms\b", re.IGNORECASE)
_TRACERT_LINE_RE = re.compile(r"^\s*(\d+)\s+(.*)$")
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_IPV6_RE = re.compile(r"\b([0-9a-fA-F]{0,4}:(?:[0-9a-fA-F]{0,4}:){1,6}[0-9a-fA-F]{0,4})\b")

_STUN_MAGIC_COOKIE = 0x2112A442
_STUN_BINDING_REQUEST = 0x0001
_STUN_BINDING_SUCCESS = 0x0101
_STUN_ATTR_MAPPED_ADDRESS = 0x0001
_STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020

_DEFAULT_DOWNLOAD_URLS: Tuple[str, ...] = (
    "https://speed.cloudflare.com/__down?bytes=25000000",
    "https://proof.ovh.net/files/10Mb.dat",
)

_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class PingMatrixRow:
    name: str
    region: str
    host: str
    min_ms: Optional[float]
    avg_ms: Optional[float]
    max_ms: Optional[float]
    jitter_ms: Optional[float]
    loss_pct: float
    grade: str


@dataclass
class MtuResult:
    host: str
    optimal_mtu: Optional[int]
    max_payload: Optional[int]
    note: str


@dataclass
class BufferbloatResult:
    idle_ms: Optional[float]
    loaded_ms: Optional[float]
    delta_ms: Optional[float]
    download_mbps: Optional[float]
    grade: str
    summary: str


@dataclass
class NatReport:
    local_ip: str
    public_ipv4: str
    public_ipv6: str
    stun_mapped_ip: str
    stun_mapped_port: Optional[int]
    cgnat_suspected: bool
    double_nat_suspected: bool
    nat_summary: str


@dataclass
class PreflightItem:
    check: str
    status: str  # "OK" | "Warning" | "Issue"
    detail: str


@dataclass
class MtrHop:
    hop: int
    ip: str
    sent: int
    loss_pct: float
    last_ms: Optional[float]
    avg_ms: Optional[float]
    best_ms: Optional[float]
    worst_ms: Optional[float]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _is_cancelled(cb: Optional[Callable[[], bool]]) -> bool:
    return bool(cb and cb())


def _sanitize_host(host: str) -> str:
    h = (host or "").strip()
    if not h or len(h) > 253 or not _SAFE_HOST_RE.match(h):
        return ""
    return h


def _run_cmd(cmd: List[str], timeout: float = 10.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        errors="replace",
        creationflags=CREATE_NO_WINDOW,
        timeout=timeout,
    )


def parse_ping_rtts(output: str) -> List[float]:
    """Extract per-reply RTT values (in ms) from Windows ping output.

    Handles English ('time=14ms', 'time<1ms') and localized Windows ping output
    ('Zeit=14ms', 'temps=14ms', 'timp=14ms', etc.) by matching reply lines.
    """
    rtts: List[float] = []
    for line in (output or "").splitlines():
        # Skip summary lines (Minimum/Maximum/Average) which contain multiple ms values
        # on a single line with commas or no TTL/bytes marker.
        low = line.lower()
        if "minimum" in low or "average" in low or "mittelwert" in low or "moyenne" in low:
            continue
        if "ttl=" not in low and "bytes=" not in low and "octets=" not in low and "baiti=" not in low:
            # Still accept lines that look like a single reply with 'time' or '<1ms'
            if "time" not in low and "zeit" not in low and "temps" not in low and "timp" not in low:
                continue
        if _PING_LT1_RE.search(line):
            rtts.append(0.5)
            continue
        m = _PING_RTT_RE.search(line)
        if m:
            try:
                rtts.append(float(m.group(1)))
            except ValueError:
                logger.debug("parse_ping_rtts: ValueError ignored", exc_info=True)
    return rtts


def ping_once(host: str, timeout_ms: int = 1000) -> Optional[float]:
    """Send a single ICMP echo via Windows ping.exe and return RTT in ms or None."""
    safe = _sanitize_host(host)
    if not safe:
        return None
    try:
        proc = _run_cmd(
            ["ping", "-n", "1", "-w", str(max(200, int(timeout_ms))), safe],
            timeout=max(2.5, timeout_ms / 1000.0 + 1.5),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    rtts = parse_ping_rtts(proc.stdout)
    return rtts[0] if rtts else None


def grade_ping(avg_ms: Optional[float], jitter_ms: Optional[float], loss_pct: float) -> str:
    """Assign a gaming latency grade (A+..F) from avg RTT, jitter, and packet loss."""
    if avg_ms is None or loss_pct >= 50.0:
        return "F"
    j = jitter_ms if jitter_ms is not None else 0.0
    if loss_pct >= 15.0 or avg_ms >= 150.0 or j >= 40.0:
        return "F"
    if loss_pct >= 5.0 or avg_ms >= 100.0 or j >= 25.0:
        return "D"
    if loss_pct > 0.0 or avg_ms >= 70.0 or j >= 15.0:
        return "C"
    if avg_ms >= 45.0 or j >= 8.0:
        return "B"
    if avg_ms >= 25.0 or j >= 4.0:
        return "A"
    return "A+"


# ---------------------------------------------------------------------------
# 1 & 2. Ping Matrix
# ---------------------------------------------------------------------------

def _probe_matrix_target(
    name: str,
    region: str,
    host: str,
    count: int,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> PingMatrixRow:
    stats = PingStats(history=max(10, count))
    for _ in range(max(1, count)):
        if _is_cancelled(is_cancelled):
            break
        rtt = ping_once(host, timeout_ms=1000)
        stats.add(rtt)

    loss = stats.loss_pct if stats.loss_pct is not None else 100.0
    avg_v = round(stats.avg, 1) if stats.avg is not None else None
    min_v = round(stats.min, 1) if stats.min is not None else None
    max_v = round(stats.max, 1) if stats.max is not None else None
    jit_v = round(stats.jitter, 1) if stats.jitter is not None else (0.0 if stats.received == 1 else None)
    grade = grade_ping(avg_v, jit_v, loss)
    return PingMatrixRow(
        name=name,
        region=region,
        host=host,
        min_ms=min_v,
        avg_ms=avg_v,
        max_ms=max_v,
        jitter_ms=jit_v,
        loss_pct=round(loss, 1),
        grade=grade,
    )


def run_ping_matrix(
    targets: Sequence[Tuple[str, str, str]] = GAMING_TARGETS,
    count: int = 4,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> List[PingMatrixRow]:
    """Probe all targets concurrently and return ordered PingMatrixRow results."""
    target_list = list(targets)
    if not target_list or _is_cancelled(is_cancelled):
        return []

    results: List[Optional[PingMatrixRow]] = [None] * len(target_list)
    max_workers = min(8, max(1, len(target_list)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {
            pool.submit(_probe_matrix_target, name, region, host, count, is_cancelled): idx
            for idx, (name, region, host) in enumerate(target_list)
        }
        for fut in concurrent.futures.as_completed(future_map):
            idx = future_map[fut]
            try:
                results[idx] = fut.result()
            except Exception as exc:
                name, region, host = target_list[idx]
                logger.debug("Ping matrix probe failed for %s: %s", host, exc)
                results[idx] = PingMatrixRow(
                    name=name, region=region, host=host,
                    min_ms=None, avg_ms=None, max_ms=None, jitter_ms=None,
                    loss_pct=100.0, grade="F",
                )
    return [r for r in results if r is not None]


# ---------------------------------------------------------------------------
# 3. Path MTU Discovery
# ---------------------------------------------------------------------------

def _df_ping_succeeds(host: str, payload_size: int) -> bool:
    """Return True if a DF-flagged ICMP echo of `payload_size` bytes succeeds."""
    try:
        proc = _run_cmd(
            ["ping", "-n", "1", "-f", "-l", str(payload_size), "-w", "800", host],
            timeout=3.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    low = out.lower()
    if "fragment" in low or "df set" in low or "100% loss" in low or "100% verlust" in low:
        return False
    return proc.returncode == 0 and bool(parse_ping_rtts(out))


def discover_path_mtu(
    host: str = "1.1.1.1",
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> MtuResult:
    """Binary-search Path MTU using DF-bit pings between payload 1200 and 1472."""
    safe = _sanitize_host(host)
    if not safe:
        return MtuResult(host=host, optimal_mtu=None, max_payload=None, note="Invalid target host.")
    if _is_cancelled(is_cancelled):
        return MtuResult(host=safe, optimal_mtu=None, max_payload=None, note="Cancelled.")

    low, high = 1200, 1472
    # Quick check at upper bound first (fast path for standard 1500 MTU links)
    if _df_ping_succeeds(safe, high):
        mtu = high + 28
        return MtuResult(
            host=safe,
            optimal_mtu=mtu,
            max_payload=high,
            note="Standard Ethernet MTU (1500 bytes) — no fragmentation detected.",
        )

    if _is_cancelled(is_cancelled):
        return MtuResult(host=safe, optimal_mtu=None, max_payload=None, note="Cancelled.")

    # Verify lower bound before binary searching
    if not _df_ping_succeeds(safe, low):
        return MtuResult(
            host=safe,
            optimal_mtu=None,
            max_payload=None,
            note="Host unreachable or ICMP blocked even at 1200-byte payload.",
        )

    best = low
    hi = high - 1
    lo = low + 1
    while lo <= hi:
        if _is_cancelled(is_cancelled):
            return MtuResult(host=safe, optimal_mtu=None, max_payload=None, note="Cancelled.")
        mid = (lo + hi) // 2
        if _df_ping_succeeds(safe, mid):
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1

    mtu = best + 28
    if mtu == 1492:
        note = "PPPoE MTU (1492 bytes) detected — normal for DSL/PPPoE fiber."
    elif mtu < 1492:
        note = f"Reduced MTU ({mtu} bytes) — likely VPN, tunnel, or ISP encapsulation overhead."
    else:
        note = f"Optimal Path MTU is {mtu} bytes (max ICMP payload {best} + 28-byte header)."
    return MtuResult(host=safe, optimal_mtu=mtu, max_payload=best, note=note)


# ---------------------------------------------------------------------------
# 4. Bufferbloat Test
# ---------------------------------------------------------------------------

def grade_bufferbloat(delta_ms: float) -> str:
    """Grade latency increase under load (delta_ms = loaded - idle)."""
    if delta_ms < 5.0:
        return "A+"
    if delta_ms < 15.0:
        return "A"
    if delta_ms < 30.0:
        return "B"
    if delta_ms < 60.0:
        return "C"
    if delta_ms < 120.0:
        return "D"
    return "F"


def run_bufferbloat_test(
    ping_host: str = "1.1.1.1",
    is_cancelled: Optional[Callable[[], bool]] = None,
    download_urls: Optional[Sequence[str]] = None,
) -> BufferbloatResult:
    """Measure idle latency, then ping concurrently while saturating download."""
    safe = _sanitize_host(ping_host)
    if not safe:
        return BufferbloatResult(None, None, None, None, "N/A", "Invalid ping host.")

    # Phase 1: Idle baseline (5 pings)
    idle_rtts: List[float] = []
    for _ in range(5):
        if _is_cancelled(is_cancelled):
            return BufferbloatResult(None, None, None, None, "N/A", "Cancelled.")
        r = ping_once(safe, timeout_ms=1000)
        if r is not None:
            idle_rtts.append(r)

    if not idle_rtts:
        return BufferbloatResult(
            None, None, None, None, "N/A",
            f"Could not reach {safe} for idle latency baseline.",
        )

    idle_ms = round(sum(idle_rtts) / len(idle_rtts), 1)

    # Phase 2: Concurrent download + loaded pings
    urls = list(download_urls) if download_urls is not None else list(_DEFAULT_DOWNLOAD_URLS)
    stop_evt = threading.Event()
    dl_stats: Dict[str, float] = {"bytes": 0.0, "elapsed": 0.0}
    dl_error: List[str] = []

    def _download_worker() -> None:
        max_duration = 5.5
        for url in urls:
            if stop_evt.is_set() or _is_cancelled(is_cancelled):
                return
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "WinClientTool-LatencyLab/1.0"},
            )
            t0 = time.perf_counter()
            read_bytes = 0
            try:
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    while not stop_evt.is_set() and not _is_cancelled(is_cancelled):
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        read_bytes += len(chunk)
                        if time.perf_counter() - t0 >= max_duration:
                            break
                elapsed = max(0.001, time.perf_counter() - t0)
                if read_bytes > 0:
                    dl_stats["bytes"] = float(read_bytes)
                    dl_stats["elapsed"] = elapsed
                    return
            except Exception as exc:
                dl_error.append(str(exc))
                continue

    dl_thread = threading.Thread(target=_download_worker, daemon=True)
    dl_thread.start()

    # Give the TCP stream a short moment to ramp up
    time.sleep(0.35)

    loaded_rtts: List[float] = []
    for _ in range(7):
        if _is_cancelled(is_cancelled):
            stop_evt.set()
            dl_thread.join(timeout=1.5)
            return BufferbloatResult(idle_ms, None, None, None, "N/A", "Cancelled.")
        if not dl_thread.is_alive() and loaded_rtts:
            break
        r = ping_once(safe, timeout_ms=1200)
        if r is not None:
            loaded_rtts.append(r)

    stop_evt.set()
    dl_thread.join(timeout=2.0)

    if dl_stats["bytes"] <= 0:
        err_note = f" ({dl_error[-1]})" if dl_error else ""
        return BufferbloatResult(
            idle_ms=idle_ms,
            loaded_ms=None,
            delta_ms=None,
            download_mbps=None,
            grade="N/A",
            summary=f"Download test stream failed{err_note}; could not measure loaded latency.",
        )

    mbps = round((dl_stats["bytes"] * 8.0) / (dl_stats["elapsed"] * 1_000_000.0), 1)
    if not loaded_rtts:
        return BufferbloatResult(
            idle_ms=idle_ms,
            loaded_ms=None,
            delta_ms=None,
            download_mbps=mbps,
            grade="N/A",
            summary="Download succeeded, but pings timed out under load (severe packet loss or ICMP blocking).",
        )

    loaded_ms = round(sum(loaded_rtts) / len(loaded_rtts), 1)
    delta_ms = round(max(0.0, loaded_ms - idle_ms), 1)
    grade = grade_bufferbloat(delta_ms)

    if grade in ("A+", "A"):
        advice = "Excellent queue management — minimal latency spike under download load."
    elif grade == "B":
        advice = "Mild bufferbloat — generally playable, though heavy downloads may cause slight jitter."
    elif grade == "C":
        advice = "Moderate bufferbloat — consider enabling SQM / QoS on your router."
    else:
        advice = "Heavy bufferbloat — downloads will cause noticeable lag spikes in games. Enable SQM/CAKE/fq_codel QoS."

    summary = f"Idle {idle_ms} ms -> Loaded {loaded_ms} ms (+{delta_ms} ms) at {mbps} Mbps. {advice}"
    return BufferbloatResult(
        idle_ms=idle_ms,
        loaded_ms=loaded_ms,
        delta_ms=delta_ms,
        download_mbps=mbps,
        grade=grade,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# 5. Pure-Python RFC 5389 STUN + NAT / CGNAT Detection
# ---------------------------------------------------------------------------

def build_stun_binding_request(tx_id: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Build a 20-byte RFC 5389 STUN Binding Request packet and return (packet, tx_id)."""
    tid = tx_id if (tx_id is not None and len(tx_id) == 12) else os.urandom(12)
    header = struct.pack("!HHI12s", _STUN_BINDING_REQUEST, 0, _STUN_MAGIC_COOKIE, tid)
    return header, tid


def parse_stun_binding_response(
    data: bytes,
    expected_tx_id: Optional[bytes] = None,
) -> Optional[Tuple[str, int]]:
    """Parse an RFC 5389 STUN Binding Response and return (mapped_ip, mapped_port)."""
    if not data or len(data) < 20:
        return None
    msg_type, msg_len, magic_cookie, tx_id = struct.unpack("!HHI12s", data[:20])
    if msg_type != _STUN_BINDING_SUCCESS or magic_cookie != _STUN_MAGIC_COOKIE:
        return None
    if expected_tx_id is not None and tx_id != expected_tx_id:
        return None

    end = min(len(data), 20 + msg_len)
    offset = 20
    fallback_mapped: Optional[Tuple[str, int]] = None

    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[offset:offset + 4])
        val_start = offset + 4
        val_end = val_start + attr_len
        if val_end > end:
            break
        val = data[val_start:val_end]

        if attr_type == _STUN_ATTR_XOR_MAPPED_ADDRESS and len(val) >= 8:
            family = val[1]
            xport = struct.unpack("!H", val[2:4])[0]
            port = xport ^ (_STUN_MAGIC_COOKIE >> 16)
            if family == 0x01 and len(val) >= 8:
                xip = struct.unpack("!I", val[4:8])[0]
                ip_int = xip ^ _STUN_MAGIC_COOKIE
                return (str(ipaddress.IPv4Address(ip_int)), port)
            if family == 0x02 and len(val) >= 20:
                mask = struct.pack("!I12s", _STUN_MAGIC_COOKIE, tx_id)
                ip_bytes = bytes(a ^ b for a, b in zip(val[4:20], mask))
                return (str(ipaddress.IPv6Address(ip_bytes)), port)

        elif attr_type == _STUN_ATTR_MAPPED_ADDRESS and len(val) >= 8:
            family = val[1]
            port = struct.unpack("!H", val[2:4])[0]
            if family == 0x01 and len(val) >= 8:
                fallback_mapped = (str(ipaddress.IPv4Address(val[4:8])), port)
            elif family == 0x02 and len(val) >= 20:
                fallback_mapped = (str(ipaddress.IPv6Address(val[4:20])), port)

        # Attributes are padded to 4-byte boundaries
        padded_len = (attr_len + 3) & ~3
        offset = val_start + padded_len

    return fallback_mapped


def stun_binding_probe(
    stun_host: str = "stun.l.google.com",
    stun_port: int = 19302,
    timeout: float = 2.0,
) -> Optional[Tuple[str, int]]:
    """Send a pure-Python RFC 5389 STUN Binding Request over UDP."""
    packet, tx_id = build_stun_binding_request()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(packet, (stun_host, int(stun_port)))
        resp, _addr = sock.recvfrom(1024)
        return parse_stun_binding_response(resp, expected_tx_id=tx_id)
    except OSError:
        return None
    finally:
        sock.close()


def _get_local_ipv4() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return ""
    finally:
        sock.close()


def _fetch_text(url: str, timeout: float = 2.5) -> str:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "WinClientTool-LatencyLab/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(128).decode("utf-8", errors="replace").strip()
    except Exception:
        logger.warning("_fetch_text: falling back after an error", exc_info=True)
        return ""


def _is_cgnat_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
        return addr in _CGNAT_NET
    except ValueError:
        return False


def _is_private_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
        return addr.is_private and not _is_cgnat_ip(ip_str)
    except ValueError:
        return False


def _probe_early_hops_for_nat(host: str = "1.1.1.1") -> Tuple[bool, bool]:
    """Quick 3-hop tracert to detect CGNAT (100.64.0.0/10) or Double NAT."""
    try:
        proc = _run_cmd(["tracert", "-d", "-h", "3", "-w", "500", host], timeout=6.0)
    except (OSError, subprocess.TimeoutExpired):
        return False, False
    hops = parse_tracert_hops(proc.stdout)
    private_count = 0
    cgnat_seen = False
    for _hop_num, ip in hops:
        if ip == "*":
            continue
        if _is_cgnat_ip(ip):
            cgnat_seen = True
        elif _is_private_ipv4(ip):
            private_count += 1
    return cgnat_seen, private_count >= 2


def detect_nat_and_public_ip() -> NatReport:
    """Inspect local IP, STUN mapped endpoint, public IPv4/IPv6, and NAT topology."""
    local_ip = _get_local_ipv4()

    # Run STUN + public IP lookups + quick 3-hop NAT check in parallel
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        f_stun = pool.submit(stun_binding_probe, "stun.l.google.com", 19302, 2.0)
        f_v4 = pool.submit(_fetch_text, "https://api.ipify.org", 2.5)
        f_v6 = pool.submit(_fetch_text, "https://api6.ipify.org", 2.0)
        f_hops = pool.submit(_probe_early_hops_for_nat, "1.1.1.1")

        stun_res = f_stun.result()
        if stun_res is None:
            stun_res = stun_binding_probe("stun1.l.google.com", 19302, 2.0)
        public_v4 = f_v4.result()
        public_v6 = f_v6.result()
        hops_cgnat, hops_double_nat = f_hops.result()

    stun_ip = stun_res[0] if stun_res else ""
    stun_port = stun_res[1] if stun_res else None

    if not public_v4 and stun_ip:
        public_v4 = stun_ip
    # Guard against IPv4 returned by api6 endpoint
    if public_v6 and ":" not in public_v6:
        public_v6 = ""

    cgnat_suspected = bool(
        hops_cgnat
        or (stun_ip and _is_cgnat_ip(stun_ip))
        or (public_v4 and _is_cgnat_ip(public_v4))
    )
    double_nat_suspected = bool(
        hops_double_nat
        or (stun_ip and public_v4 and stun_ip != public_v4)
    )

    if not local_ip and not public_v4 and not stun_ip:
        summary = "Offline or unable to determine public IP / NAT state."
    elif local_ip and public_v4 and local_ip == public_v4:
        summary = "Direct public IP (no NAT detected) — optimal for peer-to-peer gaming."
    elif cgnat_suspected:
        summary = (
            "CGNAT suspected (RFC 6598 100.64.0.0/10 carrier NAT detected). "
            "Inbound port forwarding and open-NAT hosting are typically unavailable."
        )
    elif double_nat_suspected:
        summary = (
            "Double NAT suspected (multiple private router hops detected). "
            "Can cause Strict NAT in games; consider Bridge Mode on the ISP modem."
        )
    else:
        summary = "Standard single-layer home NAT — healthy for gaming (enable UPnP or port forwarding if hosting)."

    return NatReport(
        local_ip=local_ip,
        public_ipv4=public_v4,
        public_ipv6=public_v6,
        stun_mapped_ip=stun_ip,
        stun_mapped_port=stun_port,
        cgnat_suspected=cgnat_suspected,
        double_nat_suspected=double_nat_suspected,
        nat_summary=summary,
    )


# ---------------------------------------------------------------------------
# 6. Gaming Pre-Flight Checks
# ---------------------------------------------------------------------------

def _read_delivery_optimization_mode() -> Optional[int]:
    """Read Delivery Optimization DODownloadMode from registry (Policies first, then Config)."""
    if winreg is None:
        return None
    paths = (
        r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config",
    )
    for subkey in paths:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
                val, _rtype = winreg.QueryValueEx(key, "DODownloadMode")
                return int(val)
        except OSError:
            logger.debug("_read_delivery_optimization_mode: OSError ignored", exc_info=True)
            continue
    return None


def _query_service_state(service_name: str) -> str:
    """Query a Windows service state via native sc.exe (no PowerShell)."""
    try:
        proc = _run_cmd(["sc.exe", "query", service_name], timeout=4.0)
    except (OSError, subprocess.TimeoutExpired):
        return "UNKNOWN"
    out = proc.stdout or ""
    if "RUNNING" in out:
        return "RUNNING"
    if "STOPPED" in out:
        # Check if disabled via sc qc
        try:
            qc = _run_cmd(["sc.exe", "qc", service_name], timeout=4.0)
            if "DISABLED" in (qc.stdout or ""):
                return "DISABLED"
        except (OSError, subprocess.TimeoutExpired):
            logger.debug("_query_service_state: (OSError, subprocess.TimeoutExpired) ignored", exc_info=True)
        return "STOPPED"
    if "1060" in out or proc.returncode != 0:
        return "MISSING"
    return "UNKNOWN"


def _query_active_adapter_and_gateway() -> Tuple[Optional[Dict[str, object]], str]:
    """Single ConstrainedLanguage-safe PowerShell query for active adapter & default gateway."""
    ps = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric,InterfaceMetric | Select-Object -First 1;"
        "$a = if ($r) { Get-NetAdapter -InterfaceIndex $r.InterfaceIndex | Select-Object Name,InterfaceDescription,LinkSpeed,MediaType,PhysicalMediaType,Status } else { $null };"
        "@{ adapter=$a; gateway=if($r){$r.NextHop}else{''} } | ConvertTo-Json -Depth 3 -Compress"
    )
    try:
        proc = _run_cmd(
            [powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", ps],
            timeout=8.0,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            return data.get("adapter"), str(data.get("gateway") or "")
    except Exception as exc:
        logger.debug("Active adapter query failed: %s", exc)
    return None, ""


def _parse_link_speed_mbps(link_speed: str) -> Optional[float]:
    """Parse PowerShell LinkSpeed strings like '1 Gbps', '2.5 Gbps', '100 Mbps' -> Mbps."""
    if not link_speed:
        return None
    m = re.search(r"(\d+(?:\.\d+)?)\s*(Gbps|Mbps|Kbps)", link_speed, re.IGNORECASE)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit == "gbps":
        return val * 1000.0
    if unit == "kbps":
        return val / 1000.0
    return val


def run_gaming_preflight(
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> List[PreflightItem]:
    """Run local Windows client pre-flight checks for online gaming."""
    items: List[PreflightItem] = []

    # 1 & 2. Connection Type + Link Speed
    adapter, gateway = _query_active_adapter_and_gateway()
    if _is_cancelled(is_cancelled):
        return items

    if adapter and isinstance(adapter, dict):
        name = str(adapter.get("Name") or "Unknown")
        desc = str(adapter.get("InterfaceDescription") or "")
        phys = str(adapter.get("PhysicalMediaType") or adapter.get("MediaType") or "")
        speed_str = str(adapter.get("LinkSpeed") or "")
        speed_mbps = _parse_link_speed_mbps(speed_str)
        is_wifi = any(tok in (name + " " + desc + " " + phys).lower() for tok in ("wi-fi", "wifi", "802.11", "wireless"))

        if is_wifi:
            items.append(PreflightItem(
                check="Connection Type",
                status="Warning",
                detail=f"Connected via Wi-Fi ({name}, {speed_str or 'unknown speed'}). Wired Ethernet lowers jitter and packet loss.",
            ))
        else:
            items.append(PreflightItem(
                check="Connection Type",
                status="OK",
                detail=f"Wired Ethernet active ({name} — {desc or 'NIC'}).",
            ))
            if speed_mbps is not None and speed_mbps <= 100.0:
                items.append(PreflightItem(
                    check="Ethernet Link Speed",
                    status="Warning",
                    detail=f"Link negotiated at {speed_str} (<=100 Mbps). Check for a damaged Cat5e/Cat6 cable or 100M switch port.",
                ))
            elif speed_mbps is not None:
                items.append(PreflightItem(
                    check="Ethernet Link Speed",
                    status="OK",
                    detail=f"Negotiated at {speed_str} — healthy Gigabit+ link.",
                ))
    else:
        items.append(PreflightItem(
            check="Connection Type",
            status="Issue",
            detail="Could not identify an active default-route network adapter.",
        ))

    if _is_cancelled(is_cancelled):
        return items

    # 3. Gateway Ping
    if gateway:
        gw_rtts = [r for r in (ping_once(gateway, 800) for _ in range(3)) if r is not None]
        if gw_rtts:
            avg_gw = round(sum(gw_rtts) / len(gw_rtts), 1)
            if avg_gw <= 3.0:
                items.append(PreflightItem(
                    check="Gateway Latency",
                    status="OK",
                    detail=f"Default gateway {gateway} responds in {avg_gw} ms avg.",
                ))
            elif avg_gw <= 10.0:
                items.append(PreflightItem(
                    check="Gateway Latency",
                    status="Warning",
                    detail=f"Default gateway {gateway} latency is {avg_gw} ms avg (expected <3 ms on LAN).",
                ))
            else:
                items.append(PreflightItem(
                    check="Gateway Latency",
                    status="Issue",
                    detail=f"High local gateway latency to {gateway}: {avg_gw} ms avg — check Wi-Fi signal or router load.",
                ))
        else:
            items.append(PreflightItem(
                check="Gateway Latency",
                status="Warning",
                detail=f"Default gateway {gateway} did not reply to ICMP ping (may be filtered by router).",
            ))
    else:
        items.append(PreflightItem(
            check="Gateway Latency",
            status="Issue",
            detail="No IPv4 default gateway found.",
        ))

    if _is_cancelled(is_cancelled):
        return items

    # 4. Delivery Optimization P2P
    do_mode = _read_delivery_optimization_mode()
    if do_mode in (2, 3):
        items.append(PreflightItem(
            check="Delivery Optimization P2P",
            status="Warning",
            detail=f"DODownloadMode={do_mode} (Internet P2P enabled). Windows Update uploads can cause ping spikes.",
        ))
    elif do_mode == 1:
        items.append(PreflightItem(
            check="Delivery Optimization P2P",
            status="OK",
            detail="DODownloadMode=1 (LAN-only P2P; no Internet upload sharing).",
        ))
    elif do_mode in (0, 99, 100):
        items.append(PreflightItem(
            check="Delivery Optimization P2P",
            status="OK",
            detail=f"DODownloadMode={do_mode} (P2P disabled — HTTP-only updates).",
        ))
    else:
        items.append(PreflightItem(
            check="Delivery Optimization P2P",
            status="OK",
            detail="Default Windows client policy (no aggressive Internet P2P override detected).",
        ))

    if _is_cancelled(is_cancelled):
        return items

    # 5. Teredo / Xbox Live Services
    svc_states = {
        "iphlpsvc": _query_service_state("iphlpsvc"),
        "XboxNetApiSvc": _query_service_state("XboxNetApiSvc"),
        "XblAuthManager": _query_service_state("XblAuthManager"),
    }
    disabled = [k for k, v in svc_states.items() if v == "DISABLED"]
    if disabled:
        items.append(PreflightItem(
            check="Xbox Live / Teredo Services",
            status="Warning",
            detail=f"Disabled services: {', '.join(disabled)}. May break Xbox Live party chat or Teredo multiplayer.",
        ))
    else:
        summary = ", ".join(f"{k}={v}" for k, v in svc_states.items())
        items.append(PreflightItem(
            check="Xbox Live / Teredo Services",
            status="OK",
            detail=f"Core services available ({summary}).",
        ))

    return items


# ---------------------------------------------------------------------------
# 7. Live MTR Snapshot
# ---------------------------------------------------------------------------

def parse_tracert_hops(output: str) -> List[Tuple[int, str]]:
    """Parse Windows `tracert -d` output into a list of `(hop_number, ip_or_star)`."""
    hops: List[Tuple[int, str]] = []
    for line in (output or "").splitlines():
        m = _TRACERT_LINE_RE.match(line)
        if not m:
            continue
        hop_num = int(m.group(1))
        rest = m.group(2).strip()
        if not rest:
            continue
        ip_m = _IPV4_RE.search(rest) or _IPV6_RE.search(rest)
        if ip_m:
            hops.append((hop_num, ip_m.group(1)))
        elif "*" in rest:
            hops.append((hop_num, "*"))
    return hops


def _probe_mtr_hop(
    hop_num: int,
    ip: str,
    rounds: int,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> MtrHop:
    if ip == "*":
        return MtrHop(
            hop=hop_num,
            ip="*",
            sent=rounds,
            loss_pct=100.0,
            last_ms=None,
            avg_ms=None,
            best_ms=None,
            worst_ms=None,
        )

    rtts: List[Optional[float]] = []
    for _ in range(max(1, rounds)):
        if _is_cancelled(is_cancelled):
            break
        rtts.append(ping_once(ip, timeout_ms=900))

    sent = len(rtts)
    valid = [r for r in rtts if r is not None]
    if sent == 0:
        loss = 100.0
    else:
        loss = round(100.0 * (sent - len(valid)) / sent, 1)

    if not valid:
        return MtrHop(
            hop=hop_num, ip=ip, sent=sent, loss_pct=loss,
            last_ms=None, avg_ms=None, best_ms=None, worst_ms=None,
        )

    return MtrHop(
        hop=hop_num,
        ip=ip,
        sent=sent,
        loss_pct=loss,
        last_ms=round(valid[-1], 1),
        avg_ms=round(sum(valid) / len(valid), 1),
        best_ms=round(min(valid), 1),
        worst_ms=round(max(valid), 1),
    )


def run_mtr_snapshot(
    host: str,
    rounds: int = 3,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> List[MtrHop]:
    """Discover route hops with `tracert -d` and measure multi-round latency per hop."""
    safe = _sanitize_host(host)
    if not safe or _is_cancelled(is_cancelled):
        return []

    try:
        proc = _run_cmd(["tracert", "-d", "-h", "20", "-w", "600", safe], timeout=30.0)
    except (OSError, subprocess.TimeoutExpired):
        return []

    if _is_cancelled(is_cancelled):
        return []

    discovered = parse_tracert_hops(proc.stdout)
    if not discovered:
        return []

    results: List[Optional[MtrHop]] = [None] * len(discovered)
    max_workers = min(10, max(1, len(discovered)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {
            pool.submit(_probe_mtr_hop, hop_num, ip, max(1, rounds), is_cancelled): idx
            for idx, (hop_num, ip) in enumerate(discovered)
        }
        for fut in concurrent.futures.as_completed(futs):
            idx = futs[fut]
            try:
                results[idx] = fut.result()
            except Exception:
                logger.debug("run_mtr_snapshot: falling back after an error", exc_info=True)
                hop_num, ip = discovered[idx]
                results[idx] = MtrHop(
                    hop=hop_num, ip=ip, sent=rounds, loss_pct=100.0,
                    last_ms=None, avg_ms=None, best_ms=None, worst_ms=None,
                )

    hops_out = [r for r in results if r is not None]
    hops_out.sort(key=lambda h: h.hop)
    return hops_out
