"""Qt-free LAN Utilities engine for standalone Windows 10/11 client PCs.

Provides:
1. LocalFileShareServer — read-only temporary HTTP file/directory share over LAN.
2. Wi-Fi profile password extraction (`netsh wlan`) & standard WIFI QR payload/ASCII.
3. Network Snapshot & Diff (adapters, listening ports, WinINET proxy, hosts hash).
4. UPnP Internet Gateway Device (IGD) SSDP M-SEARCH discovery.
5. Pure-Python SNTP (UDP:123) clock offset checker.
6. One-click Markdown diagnostic summary builder.

Strict rules:
- Zero PyQt6 imports.
- Zero top-level pythoncom imports.
- Zero PowerShell Add-Type usage.
- Standalone client / workgroup scope only.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import logging
import mimetypes
import os
import re
import socket
import struct
import subprocess
import threading
import time
import urllib.parse
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_NTP_EPOCH_DELTA = 2208988800  # Seconds between 1900-01-01 and 1970-01-01
_HOSTS_PATH = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
_SSDP_MCAST_ADDR = ("239.255.255.250", 1900)
_SSDP_IGD_ST = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"


# ---------------------------------------------------------------------------
# 1. Local Temporary HTTP File Share
# ---------------------------------------------------------------------------

def get_primary_lan_ip() -> str:
    """Return the primary outbound LAN IPv4 address without sending packets."""
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        # TEST-NET-1 (RFC 5737) — UDP connect selects the default route interface
        # without transmitting any traffic over the network.
        sock.connect(("192.0.2.1", 80))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("0."):
            return ip
    except OSError:
        logger.debug("get_primary_lan_ip: OSError ignored", exc_info=True)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                logger.debug("get_primary_lan_ip: OSError ignored", exc_info=True)

    try:
        host_ip = socket.gethostbyname(socket.gethostname())
        if host_ip and not host_ip.startswith("0."):
            return host_ip
    except OSError:
        logger.debug("get_primary_lan_ip: OSError ignored", exc_info=True)
    return "127.0.0.1"


class _ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class LocalFileShareServer:
    """Read-only temporary HTTP server sharing a single file or a directory."""

    def __init__(
        self,
        target_path: str,
        bind_ip: str = "0.0.0.0",
        port: int = 0,
        on_access: Optional[Callable[[str, str, str, int], None]] = None,
    ) -> None:
        self._target = Path(target_path).resolve()
        if not self._target.exists():
            raise FileNotFoundError(f"Target path does not exist: {target_path}")
        self._is_file = self._target.is_file()
        self.bind_ip = bind_ip or "0.0.0.0"
        self.port = int(port)
        self._on_access = on_access
        self._server: Optional[_ReusableThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._access_log: List[Tuple[str, str, str, int]] = []
        self.url: str = ""

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._server is not None and self._thread is not None and self._thread.is_alive()

    def get_access_log(self) -> List[Tuple[str, str, str, int]]:
        with self._lock:
            return list(self._access_log)

    def _record_access(self, client_ip: str, path: str, status: int) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        entry = (ts, client_ip, path, int(status))
        with self._lock:
            self._access_log.append(entry)
            if len(self._access_log) > 500:
                del self._access_log[: len(self._access_log) - 500]
        if self._on_access is not None:
            try:
                self._on_access(ts, client_ip, path, int(status))
            except Exception:
                logger.debug("Access log callback failed", exc_info=True)

    def _make_handler_class(self):
        owner = self

        if self._is_file:
            target_file = self._target
            expected_name = target_file.name

            class _SingleFileHandler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def _serve_file(self, send_body: bool) -> None:
                    req_path = urllib.parse.urlsplit(self.path).path
                    unquoted = urllib.parse.unquote(req_path).lstrip("/")
                    if unquoted not in ("", expected_name):
                        self.send_error(404, "File not found")
                        return
                    try:
                        stat = target_file.stat()
                        ctype, _ = mimetypes.guess_type(str(target_file))
                        ctype = ctype or "application/octet-stream"
                        self.send_response(200)
                        self.send_header("Content-Type", ctype)
                        self.send_header("Content-Length", str(stat.st_size))
                        self.send_header(
                            "Content-Disposition",
                            f'inline; filename="{expected_name}"',
                        )
                        self.send_header("Cache-Control", "no-store")
                        self.end_headers()
                        if send_body:
                            with target_file.open("rb") as fh:
                                while True:
                                    chunk = fh.read(65536)
                                    if not chunk:
                                        break
                                    self.wfile.write(chunk)
                    except OSError as exc:
                        self.send_error(500, f"Read error: {exc}")

                def do_GET(self) -> None:
                    self._serve_file(send_body=True)

                def do_HEAD(self) -> None:
                    self._serve_file(send_body=False)

                def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
                    try:
                        status = int(code)
                    except (TypeError, ValueError):
                        status = 0
                    client_ip = self.client_address[0] if self.client_address else ""
                    owner._record_access(client_ip, self.path, status)

                def log_message(self, format: str, *args: Any) -> None:
                    # Silence default stderr logging.
                    return

            return _SingleFileHandler

        # Directory mode (read-only SimpleHTTPRequestHandler)
        class _ReadOnlyDirHandler(http.server.SimpleHTTPRequestHandler):
            def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
                try:
                    status = int(code)
                except (TypeError, ValueError):
                    status = 0
                client_ip = self.client_address[0] if self.client_address else ""
                owner._record_access(client_ip, self.path, status)

            def log_message(self, format: str, *args: Any) -> None:
                return

        return partial(_ReadOnlyDirHandler, directory=str(self._target))

    def start(self) -> str:
        """Start serving in a daemon thread and return the accessible HTTP URL."""
        with self._lock:
            if self._server is not None:
                return self.url

            handler_cls = self._make_handler_class()
            server = _ReusableThreadingHTTPServer((self.bind_ip, self.port), handler_cls)
            actual_port = server.server_address[1]
            self.port = actual_port

            display_host = (
                get_primary_lan_ip()
                if self.bind_ip in ("0.0.0.0", "", "::")
                else self.bind_ip
            )
            if self._is_file:
                encoded = urllib.parse.quote(self._target.name)
                self.url = f"http://{display_host}:{actual_port}/{encoded}"
            else:
                self.url = f"http://{display_host}:{actual_port}/"

            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.2},
                name=f"LanShare-{actual_port}",
                daemon=True,
            )
            self._server = server
            self._thread = thread
            thread.start()
            return self.url

    def stop(self) -> None:
        """Stop the HTTP server cleanly. Safe to call multiple times."""
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None

        if server is not None:
            try:
                server.shutdown()
            except Exception:
                logger.debug("HTTP server shutdown error", exc_info=True)
            try:
                server.server_close()
            except Exception:
                logger.debug("HTTP server close error", exc_info=True)
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def __enter__(self) -> "LocalFileShareServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# 2. Wi-Fi Profile Password & QR Payload
# ---------------------------------------------------------------------------

_PROFILE_LINE_RE = re.compile(r"^\s*(?:All User Profile|Current User Profile)\s*:\s*(.+?)\s*$", re.IGNORECASE)
_KV_LINE_RE = re.compile(r"^\s*([^:]+?)\s*:\s*(.*?)\s*$")


def parse_wifi_profile_list(output: str) -> List[str]:
    """Parse profile names from `netsh wlan show profiles` output."""
    profiles: List[str] = []
    seen: set[str] = set()
    for line in output.splitlines():
        m = _PROFILE_LINE_RE.match(line)
        if m:
            name = m.group(1).strip()
            if name and name not in seen:
                seen.add(name)
                profiles.append(name)
    return profiles


def _normalize_wifi_qr_auth(auth: str) -> str:
    upper = (auth or "").strip().upper()
    if not upper or upper in ("OPEN", "NOPASS", "NONE"):
        return "nopass"
    if "WEP" in upper:
        return "WEP"
    if "WPA" in upper or "RSN" in upper:
        return "WPA"
    if upper == "SAE":
        return "SAE"
    return "WPA"


def parse_wifi_profile_detail(output: str, fallback_ssid: str = "") -> Dict[str, str]:
    """Parse SSID, authentication, cipher, and key content from `netsh wlan show profile`."""
    ssid = fallback_ssid
    auth = ""
    cipher = ""
    security_key = ""
    password = ""

    for line in output.splitlines():
        m = _KV_LINE_RE.match(line)
        if not m:
            continue
        key = m.group(1).strip().lower()
        val = m.group(2).strip()
        if key == "ssid name":
            cleaned = val.strip('"')
            if cleaned:
                ssid = cleaned
        elif key == "authentication":
            auth = val
        elif key == "cipher":
            cipher = val
        elif key == "security key":
            security_key = val
        elif key == "key content":
            password = val

    return {
        "ssid": ssid,
        "auth": auth or "Unknown",
        "cipher": cipher or "None",
        "security_key": security_key or ("Present" if password else "Absent"),
        "password": password,
        "qr_auth": _normalize_wifi_qr_auth(auth),
    }


def list_wifi_profiles_with_keys() -> List[Dict[str, str]]:
    """Enumerate saved Windows Wi-Fi profiles and their cleartext keys via netsh."""
    try:
        proc = subprocess.run(
            ["netsh", "wlan", "show", "profiles"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=_CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("netsh wlan show profiles failed: %s", exc)
        return []

    if proc.returncode != 0:
        return []

    names = parse_wifi_profile_list(proc.stdout or "")
    results: List[Dict[str, str]] = []
    for name in names:
        try:
            detail_proc = subprocess.run(
                ["netsh", "wlan", "show", "profile", f"name={name}", "key=clear"],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=_CREATE_NO_WINDOW,
            )
            detail = parse_wifi_profile_detail(detail_proc.stdout or "", fallback_ssid=name)
        except (OSError, subprocess.SubprocessError):
            detail = parse_wifi_profile_detail("", fallback_ssid=name)
        results.append(detail)
    return results


def _escape_wifi_qr_field(value: str) -> str:
    """Escape `\\`, `;`, `,`, and `:` per standard ZXing Wi-Fi QR format."""
    escaped = value.replace("\\", "\\\\")
    escaped = escaped.replace(";", "\\;")
    escaped = escaped.replace(",", "\\,")
    escaped = escaped.replace(":", "\\:")
    return escaped


def build_wifi_qr_payload(ssid: str, password: str, auth: str = "WPA") -> str:
    """Build a standard `WIFI:T:...;S:...;P:...;;` QR code payload string."""
    norm_auth = _normalize_wifi_qr_auth(auth)
    esc_ssid = _escape_wifi_qr_field(ssid or "")
    esc_pwd = "" if norm_auth == "nopass" else _escape_wifi_qr_field(password or "")
    return f"WIFI:T:{norm_auth};S:{esc_ssid};P:{esc_pwd};;"


def render_simple_qr_ascii(text: str) -> str:
    """Render `text` as a compact Unicode QR block if `qrcode` is installed,
    or return a clean deterministic visual payload block otherwise."""
    payload = text or ""
    try:
        import qrcode  # type: ignore[import-not-found]

        qr = qrcode.QRCode(border=1)
        qr.add_data(payload)
        qr.make(fit=True)
        matrix = qr.get_matrix()
        lines: List[str] = []
        for r in range(0, len(matrix), 2):
            top = matrix[r]
            bot = matrix[r + 1] if r + 1 < len(matrix) else [False] * len(top)
            row_chars = []
            for t_px, b_px in zip(top, bot):
                if t_px and b_px:
                    row_chars.append("█")
                elif t_px:
                    row_chars.append("▀")
                elif b_px:
                    row_chars.append("▄")
                else:
                    row_chars.append(" ")
            lines.append("".join(row_chars))
        return "\n".join(lines)
    except Exception:
        logger.warning("render_simple_qr_ascii: import() failed", exc_info=True)

    # Deterministic, dependency-free visual payload block
    digest = hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()
    bits = bin(int(digest[:32], 16))[2:].zfill(128)
    grid_rows: List[str] = []
    for row_idx in range(8):
        chunk = bits[row_idx * 16 : (row_idx + 1) * 16]
        grid_rows.append("".join("██" if b == "1" else "  " for b in chunk))

    border = "+" + "-" * 34 + "+"
    block = [
        "QR Payload (install `qrcode` for scannable matrix):",
        payload,
        "",
        f"Payload SHA-256: {digest[:16]}",
        border,
        *[f"| {row} |" for row in grid_rows],
        border,
    ]
    return "\n".join(block)


# ---------------------------------------------------------------------------
# 3. Network Snapshot & Diff
# ---------------------------------------------------------------------------

def _read_wininet_proxy() -> Dict[str, Any]:
    """Read current-user WinINET proxy settings from HKCU via winreg."""
    result: Dict[str, Any] = {
        "enabled": False,
        "server": "",
        "override": "",
        "auto_config_url": "",
    }
    try:
        import winreg

        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as key:
            for reg_name, out_key, cast in (
                ("ProxyEnable", "enabled", bool),
                ("ProxyServer", "server", str),
                ("ProxyOverride", "override", str),
                ("AutoConfigURL", "auto_config_url", str),
            ):
                try:
                    val, _ = winreg.QueryValueEx(key, reg_name)
                    result[out_key] = cast(val)
                except FileNotFoundError:
                    logger.debug("_read_wininet_proxy: FileNotFoundError ignored", exc_info=True)
    except Exception as exc:
        logger.debug("Unable to read WinINET proxy settings: %s", exc)
    return result


def _hash_hosts_file(hosts_path: Optional[Path] = None) -> str:
    target = hosts_path or _HOSTS_PATH
    try:
        data = target.read_bytes()
        return hashlib.sha256(data).hexdigest()
    except OSError:
        return ""


def capture_network_snapshot() -> Dict[str, Any]:
    """Capture a point-in-time snapshot of local network configuration."""
    import psutil

    adapters: Dict[str, Dict[str, Any]] = {}
    addrs_map = psutil.net_if_addrs()
    stats_map = psutil.net_if_stats()

    af_link = getattr(psutil, "AF_LINK", -1)
    for name in sorted(addrs_map.keys()):
        ipv4: List[str] = []
        ipv6: List[str] = []
        mac = ""
        for addr in addrs_map[name]:
            if addr.family == socket.AF_INET and addr.address:
                ipv4.append(addr.address)
            elif addr.family == socket.AF_INET6 and addr.address:
                # Strip interface scope ID (%12) for cleaner display/comparison
                ipv6.append(addr.address.split("%")[0])
            elif addr.family == af_link and addr.address:
                mac = addr.address.upper()

        st = stats_map.get(name)
        adapters[name] = {
            "is_up": bool(st.isup) if st is not None else False,
            "speed_mbps": int(st.speed) if st is not None else 0,
            "mtu": int(st.mtu) if st is not None else 0,
            "ipv4": sorted(set(ipv4)),
            "ipv6": sorted(set(ipv6)),
            "mac": mac,
        }

    listening_ports: set[int] = set()
    listening_count = 0
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == psutil.CONN_LISTEN:
                listening_count += 1
                if conn.laddr:
                    listening_ports.add(int(conn.laddr.port))
    except (psutil.AccessDenied, PermissionError, OSError) as exc:
        logger.debug("net_connections limited: %s", exc)

    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "hostname": socket.gethostname(),
        "primary_ip": get_primary_lan_ip(),
        "adapters": adapters,
        "listening_ports_count": listening_count,
        "listening_ports": sorted(listening_ports),
        "proxy": _read_wininet_proxy(),
        "hosts_sha256": _hash_hosts_file(),
    }


def diff_network_snapshots(before: Dict[str, Any], after: Dict[str, Any]) -> List[str]:
    """Return a human-readable list of all meaningful changes between two snapshots."""
    changes: List[str] = []

    if before.get("hostname") != after.get("hostname"):
        changes.append(
            f"Hostname changed: {before.get('hostname')!r} -> {after.get('hostname')!r}"
        )
    if before.get("primary_ip") != after.get("primary_ip"):
        changes.append(
            f"Primary LAN IP changed: {before.get('primary_ip')} -> {after.get('primary_ip')}"
        )

    b_adapters: Dict[str, Dict[str, Any]] = before.get("adapters") or {}
    a_adapters: Dict[str, Dict[str, Any]] = after.get("adapters") or {}

    for name in sorted(set(b_adapters.keys()) | set(a_adapters.keys())):
        if name not in b_adapters:
            changes.append(f"Adapter added: {name}")
            continue
        if name not in a_adapters:
            changes.append(f"Adapter removed: {name}")
            continue

        b_ad = b_adapters[name]
        a_ad = a_adapters[name]
        if b_ad.get("is_up") != a_ad.get("is_up"):
            b_state = "UP" if b_ad.get("is_up") else "DOWN"
            a_state = "UP" if a_ad.get("is_up") else "DOWN"
            changes.append(f"Adapter '{name}' link state: {b_state} -> {a_state}")
        if b_ad.get("speed_mbps") != a_ad.get("speed_mbps"):
            changes.append(
                f"Adapter '{name}' speed: {b_ad.get('speed_mbps')} Mbps -> {a_ad.get('speed_mbps')} Mbps"
            )
        if b_ad.get("mac") != a_ad.get("mac"):
            changes.append(
                f"Adapter '{name}' MAC: {b_ad.get('mac')} -> {a_ad.get('mac')}"
            )

        b_v4 = set(b_ad.get("ipv4") or [])
        a_v4 = set(a_ad.get("ipv4") or [])
        for ip in sorted(a_v4 - b_v4):
            changes.append(f"Adapter '{name}' IPv4 added: {ip}")
        for ip in sorted(b_v4 - a_v4):
            changes.append(f"Adapter '{name}' IPv4 removed: {ip}")

        b_v6 = set(b_ad.get("ipv6") or [])
        a_v6 = set(a_ad.get("ipv6") or [])
        for ip in sorted(a_v6 - b_v6):
            changes.append(f"Adapter '{name}' IPv6 added: {ip}")
        for ip in sorted(b_v6 - a_v6):
            changes.append(f"Adapter '{name}' IPv6 removed: {ip}")

    b_count = before.get("listening_ports_count")
    a_count = after.get("listening_ports_count")
    if b_count != a_count:
        changes.append(f"Listening TCP sockets count: {b_count} -> {a_count}")

    b_ports = set(before.get("listening_ports") or [])
    a_ports = set(after.get("listening_ports") or [])
    if b_ports != a_ports:
        added_ports = sorted(a_ports - b_ports)
        removed_ports = sorted(b_ports - a_ports)
        if added_ports:
            changes.append(f"Listening TCP ports opened: {', '.join(map(str, added_ports))}")
        if removed_ports:
            changes.append(f"Listening TCP ports closed: {', '.join(map(str, removed_ports))}")

    b_proxy = before.get("proxy") or {}
    a_proxy = after.get("proxy") or {}
    for field in ("enabled", "server", "override", "auto_config_url"):
        if b_proxy.get(field) != a_proxy.get(field):
            changes.append(
                f"Proxy {field}: {b_proxy.get(field)!r} -> {a_proxy.get(field)!r}"
            )

    b_hosts = before.get("hosts_sha256") or ""
    a_hosts = after.get("hosts_sha256") or ""
    if b_hosts != a_hosts:
        changes.append(
            f"Hosts file SHA-256 changed: {b_hosts[:12] or 'none'} -> {a_hosts[:12] or 'none'}"
        )

    return changes


def save_snapshot(snap: Dict[str, Any], path: str) -> None:
    """Persist a network snapshot dictionary as UTF-8 JSON."""
    Path(path).write_text(json.dumps(snap, indent=2, sort_keys=True), encoding="utf-8")


def load_snapshot(path: str) -> Dict[str, Any]:
    """Load a network snapshot dictionary from a JSON file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Snapshot JSON root must be an object")
    return data


# ---------------------------------------------------------------------------
# 4. UPnP IGD Discovery (SSDP M-SEARCH)
# ---------------------------------------------------------------------------

def parse_ssdp_response(raw_bytes: bytes, sender_ip: str = "") -> Optional[Dict[str, str]]:
    """Parse a raw SSDP HTTP-like UDP response into a normalized dictionary."""
    try:
        text = raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        logger.warning("parse_ssdp_response: falling back after an error", exc_info=True)
        return None

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return None
    if not lines[0].upper().startswith("HTTP/1."):
        return None

    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers[k.strip().upper()] = v.strip()

    if not headers.get("LOCATION") and not headers.get("USN") and not headers.get("SERVER"):
        return None

    return {
        "ip": sender_ip,
        "location": headers.get("LOCATION", ""),
        "server": headers.get("SERVER", ""),
        "usn": headers.get("USN", ""),
        "st": headers.get("ST", ""),
        "cache_control": headers.get("CACHE-CONTROL", ""),
    }


def discover_upnp_igd(timeout: float = 2.0) -> List[Dict[str, str]]:
    """Send an SSDP M-SEARCH multicast for UPnP InternetGatewayDevice:1."""
    timeout = max(0.2, float(timeout))
    mx = max(1, min(5, int(timeout)))
    request = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {_SSDP_MCAST_ADDR[0]}:{_SSDP_MCAST_ADDR[1]}\r\n"
        'MAN: "ssdp:discover"\r\n'
        f"MX: {mx}\r\n"
        f"ST: {_SSDP_IGD_ST}\r\n"
        "\r\n"
    ).encode("ascii")

    results: List[Dict[str, str]] = []
    seen: set[Tuple[str, str]] = set()
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(timeout)
        sock.sendto(request, _SSDP_MCAST_ADDR)

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                logger.debug("discover_upnp_igd: socket.timeout ignored", exc_info=True)
                break
            except OSError:
                logger.debug("discover_upnp_igd: OSError ignored", exc_info=True)
                break

            parsed = parse_ssdp_response(data, sender_ip=addr[0] if addr else "")
            if parsed is None:
                continue
            dedupe_key = (parsed["location"], parsed["usn"])
            if dedupe_key not in seen:
                seen.add(dedupe_key)
                results.append(parsed)
    except OSError as exc:
        logger.debug("SSDP UPnP discovery error: %s", exc)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                logger.debug("discover_upnp_igd: OSError ignored", exc_info=True)

    return results


# ---------------------------------------------------------------------------
# 5. NTP Clock Offset Checker (Pure-Python SNTP UDP:123)
# ---------------------------------------------------------------------------

def parse_ntp_response(
    packet: bytes,
    t1_unix: float,
    t4_unix: float,
) -> Tuple[float, float, int]:
    """Parse a 48-byte SNTP response packet and compute `(offset_ms, delay_ms, stratum)`."""
    if len(packet) < 48:
        raise ValueError(f"NTP response too short ({len(packet)} bytes, expected >= 48)")

    li_vn_mode, stratum = struct.unpack("!BB", packet[:2])
    leap_indicator = (li_vn_mode >> 6) & 0x03
    if leap_indicator == 3:
        raise ValueError("NTP server clock is unsynchronized (LI=3)")
    if stratum == 0:
        raise ValueError("NTP server returned stratum 0 (Kiss-o'-Death / unspecified)")

    rx_sec, rx_frac, tx_sec, tx_frac = struct.unpack("!IIII", packet[32:48])
    if tx_sec == 0:
        raise ValueError("NTP response has zero transmit timestamp")

    t2 = (rx_sec - _NTP_EPOCH_DELTA) + (rx_frac / float(1 << 32))
    t3 = (tx_sec - _NTP_EPOCH_DELTA) + (tx_frac / float(1 << 32))

    # RFC 4330 standard SNTP offset & round-trip delay formulas
    offset_sec = ((t2 - t1_unix) + (t3 - t4_unix)) / 2.0
    delay_sec = max(0.0, (t4_unix - t1_unix) - (t3 - t2))
    return offset_sec * 1000.0, delay_sec * 1000.0, stratum


def check_ntp_offset(
    server: str = "pool.ntp.org",
    timeout: float = 2.5,
) -> Tuple[bool, Optional[float], str]:
    """Query an NTP server over UDP:123 and return `(ok, offset_ms, message)`."""
    host = (server or "pool.ntp.org").strip()
    if not host:
        return False, None, "NTP server hostname is empty."

    # LI=0, VN=4, Mode=3 (Client) -> 0x23 followed by 47 zero bytes
    request = b"\x23" + b"\x00" * 47
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(max(0.2, float(timeout)))
        t1 = time.time()
        sock.sendto(request, (host, 123))
        data, _ = sock.recvfrom(1024)
        t4 = time.time()
        offset_ms, delay_ms, stratum = parse_ntp_response(data, t1, t4)
        rounded = round(offset_ms, 2)
        msg = (
            f"Server {host} (stratum {stratum}): "
            f"offset {rounded:+.2f} ms, RTT {delay_ms:.1f} ms"
        )
        return True, rounded, msg
    except (OSError, ValueError) as exc:
        return False, None, f"NTP check failed ({host}): {exc}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                logger.debug("check_ntp_offset: OSError ignored", exc_info=True)


# ---------------------------------------------------------------------------
# 6. One-Click Diagnostic Markdown Summary
# ---------------------------------------------------------------------------

def build_diagnostic_markdown_summary(
    snapshot: Dict[str, Any],
    ntp_note: str = "",
) -> str:
    """Build a crisp 8–12 line Markdown diagnostic summary ready for Discord/chat."""
    hostname = snapshot.get("hostname") or "Unknown"
    timestamp = snapshot.get("timestamp") or datetime.now().isoformat(timespec="seconds")
    primary_ip = snapshot.get("primary_ip") or "N/A"

    adapters: Dict[str, Dict[str, Any]] = snapshot.get("adapters") or {}
    active_parts: List[str] = []
    for name, info in adapters.items():
        if info.get("is_up"):
            ips = info.get("ipv4") or []
            ip_str = ips[0] if ips else "no IPv4"
            speed = info.get("speed_mbps") or 0
            spd_str = f"{speed} Mbps" if speed > 0 else "link up"
            active_parts.append(f"`{name}` ({ip_str}, {spd_str})")
    active_summary = ", ".join(active_parts[:3]) if active_parts else "None detected"
    if len(active_parts) > 3:
        active_summary += f" (+{len(active_parts) - 3} more)"

    listening_count = snapshot.get("listening_ports_count", 0)

    proxy = snapshot.get("proxy") or {}
    if proxy.get("enabled"):
        proxy_summary = f"Enabled (`{proxy.get('server') or 'unspecified'}`)"
    elif proxy.get("auto_config_url"):
        proxy_summary = f"PAC (`{proxy.get('auto_config_url')}`)"
    else:
        proxy_summary = "Direct (disabled)"

    hosts_hash = (snapshot.get("hosts_sha256") or "")[:12] or "unreadable"
    ntp_line = ntp_note.strip() if ntp_note and ntp_note.strip() else "Not checked"

    lines = [
        f"### Network Diagnostic Summary — `{hostname}`",
        f"- **Captured:** `{timestamp}`",
        f"- **Primary LAN IP:** `{primary_ip}`",
        f"- **Active Adapters:** {active_summary}",
        f"- **Total Adapters:** {len(adapters)} ({len(active_parts)} up)",
        f"- **Listening TCP Sockets:** `{listening_count}`",
        f"- **System Proxy:** {proxy_summary}",
        f"- **Hosts SHA-256:** `{hosts_hash}`",
        f"- **NTP Clock:** {ntp_line}",
    ]
    return "\n".join(lines)
