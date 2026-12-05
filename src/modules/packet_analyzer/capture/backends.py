"""4-Tier Windows Packet Capture Backends + Ironclad Teardown Manager.

Priority order:
  Tier 1: tshark.exe / dumpcap.exe + Npcap (full 3,000+ protocol Wireshark parity)
  Tier 2: Windows built-in PktMon.exe (zero install, SAC-safe, surfaces WFP drops)
  Tier 3: Scapy + Npcap (lazy-imported AsyncSniffer)
  Tier 4: Pure-stdlib Windows Raw Socket (SIO_RCVALL, IPv4 L3 fallback)
"""
from __future__ import annotations

import atexit
import ctypes
import logging
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable, Optional
import uuid

from modules.packet_analyzer.capture.base import (
    BackendInfo,
    CaptureBackend,
    CaptureOptions,
    RawPacket,
)
from modules.packet_analyzer.capture.pcap_io import read_capture_file
from modules.packet_analyzer.capture.process_mapper import ProcessMapper

logger = logging.getLogger(__name__)
CREATE_NO_WINDOW = 0x08000000


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        logger.warning("is_admin: falling back after an error", exc_info=True)
        return False


def _npcap_installed() -> tuple[bool, bool]:
    """Return `(installed, admin_only)` for Npcap."""
    dlls = (
        r"C:\Windows\System32\Npcap\wpcap.dll",
        r"C:\Windows\System32\wpcap.dll",
    )
    installed = any(os.path.isfile(p) for p in dlls)
    admin_only = True
    if installed and sys.platform == "win32":
        try:
            import winreg

            admin_only = False
            for subkey in (
                r"SYSTEM\CurrentControlSet\Services\npcap\Parameters",
                r"SYSTEM\CurrentControlSet\Services\npcap",
            ):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
                        val, _ = winreg.QueryValueEx(key, "AdminOnly")
                        admin_only = bool(val)
                        break
                except OSError:
                    logger.debug("_npcap_installed: OSError ignored", exc_info=True)
                    continue
        except OSError:
            admin_only = False
    return installed, admin_only


def find_wireshark_binary(exe_name: str) -> str:
    """Locate `tshark.exe` or `dumpcap.exe` via PATH, Program Files, or Registry."""
    found = shutil.which(exe_name)
    if found:
        return found
    for base in (r"C:\Program Files\Wireshark", r"C:\Program Files (x86)\Wireshark"):
        cand = os.path.join(base, exe_name)
        if os.path.isfile(cand):
            return cand
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe",
            ) as key:
                ws_path, _ = winreg.QueryValueEx(key, "")
                cand = os.path.join(os.path.dirname(ws_path), exe_name)
                if os.path.isfile(cand):
                    return cand
        except OSError:
            logger.debug("find_wireshark_binary: OSError ignored", exc_info=True)
    return ""


def _capture_temp_dir() -> Path:
    d = Path(tempfile.gettempdir()) / "WinClientTool" / "captures" / uuid.uuid4().hex[:8]
    d.mkdir(parents=True, exist_ok=True)
    return d


def cleanup_stale_capture_temps(max_age_hours: float = 24.0) -> int:
    """Prune stale `%TEMP%/WinClientTool/captures/*` session folders older than `max_age_hours`."""
    base = Path(tempfile.gettempdir()) / "WinClientTool" / "captures"
    if not base.is_dir():
        return 0
    cutoff = time.time() - (max_age_hours * 3600.0)
    removed = 0
    for child in base.iterdir():
        try:
            if child.is_dir() and child.stat().st_mtime < cutoff:
                shutil.rmtree(child, ignore_errors=True)
                removed += 1
        except OSError:
            logger.debug("cleanup_stale_capture_temps: OSError ignored", exc_info=True)
            continue
    return removed


def deduplicate_pktmon_packets(packets: list[RawPacket], window_s: float = 0.002) -> list[RawPacket]:
    """Remove back-to-back identical frames logged by PktMon across multiple Windows stack layers."""
    if len(packets) <= 1:
        return packets
    out: list[RawPacket] = []
    for pkt in packets:
        if (
            out
            and not pkt.drop_reason
            and pkt.raw_bytes == out[-1].raw_bytes
            and abs(pkt.timestamp - out[-1].timestamp) < window_s
        ):
            continue
        out.append(pkt)
    return out


def _attribute_raw_packet(raw: bytes, link_type: int, mapper: Optional[ProcessMapper]) -> tuple[int, str]:
    """Resolve local Windows `(pid, process_name)` for an Ethernet or Raw-IP frame."""
    if mapper is None or not raw:
        return -1, ""
    off = 0
    if link_type == 1:  # Ethernet II
        if len(raw) < 14:
            return -1, ""
        etype = (raw[12] << 8) | raw[13]
        off = 18 if etype == 0x8100 else 14
    elif link_type == 0:
        off = 4
    if off >= len(raw):
        return -1, ""
    ver = (raw[off] >> 4) & 0x0F
    if ver == 4:
        if len(raw) < off + 24:
            return -1, ""
        ihl = (raw[off] & 0x0F) * 4
        proto_num = raw[off + 9]
        if proto_num not in (6, 17) or len(raw) < off + ihl + 4:
            return -1, ""
        s_ip = socket.inet_ntoa(raw[off + 12 : off + 16])
        d_ip = socket.inet_ntoa(raw[off + 16 : off + 20])
        l4 = off + ihl
    elif ver == 6:
        if len(raw) < off + 44:
            return -1, ""
        proto_num = raw[off + 6]
        if proto_num not in (6, 17):
            return -1, ""
        s_ip = socket.inet_ntop(socket.AF_INET6, raw[off + 8 : off + 24])
        d_ip = socket.inet_ntop(socket.AF_INET6, raw[off + 24 : off + 40])
        l4 = off + 40
    else:
        return -1, ""
    s_port = (raw[l4] << 8) | raw[l4 + 1]
    d_port = (raw[l4 + 2] << 8) | raw[l4 + 3]
    return mapper.lookup("TCP" if proto_num == 6 else "UDP", s_ip, s_port, d_ip, d_port)


# ---------------------------------------------------------------------------
# Tier 1: tshark / dumpcap + Npcap
# ---------------------------------------------------------------------------
class TsharkBackend(CaptureBackend):
    tier = 1
    backend_id = "tshark"
    display_name = "Wireshark Engine (tshark + Npcap)"

    def __init__(self) -> None:
        self._proc: Optional[subprocess.Popen] = None
        self._stop_evt = threading.Event()
        self._temp_dir: Optional[Path] = None
        self._pcapng_path: Optional[Path] = None

    @property
    def last_pcapng_path(self) -> Optional[Path]:
        return self._pcapng_path

    @classmethod
    def probe(cls) -> BackendInfo:
        tshark = find_wireshark_binary("tshark.exe")
        dumpcap = find_wireshark_binary("dumpcap.exe")
        npcap_ok, admin_only = _npcap_installed()
        version = ""
        if tshark:
            try:
                res = subprocess.run(
                    [tshark, "-v"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=CREATE_NO_WINDOW,
                    stdin=subprocess.DEVNULL,
                    timeout=4,
                )
                first_line = (res.stdout or "").splitlines()[0] if res.stdout else ""
                version = first_line.strip()
            except Exception:
                logger.warning("probe: run() failed", exc_info=True)
        avail = bool((dumpcap or tshark) and npcap_ok)
        detail = (
            f"{version or 'tshark ready'} with Npcap (3,000+ protocols)"
            if avail
            else "Install Wireshark/tshark + Npcap to unlock 3,000+ protocol dissection."
        )
        return BackendInfo(
            tier=cls.tier,
            id=cls.backend_id,
            display_name=cls.display_name,
            available=avail,
            requires_admin=admin_only,
            detail=detail,
            binary_path=tshark or dumpcap,
            version=version,
            supports_bpf=True,
            supports_l2=True,
            supports_deep_tshark=bool(tshark),
        )

    def start(
        self,
        options: CaptureOptions,
        on_batch: Callable[[list[RawPacket]], None],
        on_status: Optional[Callable[[str], None]] = None,
    ) -> None:
        self._stop_evt.clear()
        exe = find_wireshark_binary("dumpcap.exe") or find_wireshark_binary("tshark.exe")
        if not exe:
            raise RuntimeError("Neither dumpcap.exe nor tshark.exe was found.")

        self._temp_dir = _capture_temp_dir()
        self._pcapng_path = self._temp_dir / "live.pcapng"
        iface_arg = options.interface.tshark_id or options.interface.name

        cmd = [exe, "-q", "-i", str(iface_arg), "-B", "32", "-w", str(self._pcapng_path)]
        if not options.promiscuous:
            cmd.append("-p")
        if options.bpf_filter.strip():
            cmd.extend(["-f", options.bpf_filter.strip()])
        if options.max_packets > 0:
            cmd.extend(["-c", str(options.max_packets)])
        if options.max_seconds > 0:
            cmd.extend(["-a", f"duration:{options.max_seconds}"])

        if on_status:
            on_status(f"Capturing via {os.path.basename(exe)} on {options.interface.name}...")

        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL,
        )

        mapper = ProcessMapper() if options.resolve_processes else None
        # Wait until process exits or stop is requested, refreshing process cache periodically
        try:
            while not self._stop_evt.is_set() and self._proc.poll() is None:
                if mapper is not None:
                    mapper.refresh(force=False)
                time.sleep(0.25)
        finally:
            self.stop()

        if self._pcapng_path and self._pcapng_path.is_file() and self._pcapng_path.stat().st_size > 0:
            batch = list(read_capture_file(self._pcapng_path))
            if mapper is not None:
                for rp in batch:
                    if rp.process_pid < 0:
                        rp.process_pid, rp.process_name = _attribute_raw_packet(
                            rp.raw_bytes, rp.link_type, mapper
                        )
            if batch:
                on_batch(batch)

    def stop(self) -> None:
        self._stop_evt.set()
        proc = self._proc
        self._proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    logger.warning("stop: kill() failed", exc_info=True)


# ---------------------------------------------------------------------------
# Tier 2: Windows Built-in PktMon.exe (Zero External Install)
# ---------------------------------------------------------------------------
class PktMonBackend(CaptureBackend):
    tier = 2
    backend_id = "pktmon"
    display_name = "Windows PktMon (Built-in)"
    requires_admin = True

    def __init__(self) -> None:
        self._stop_evt = threading.Event()
        self._active = False
        self._temp_dir: Optional[Path] = None
        self._pcapng_path: Optional[Path] = None

    @property
    def last_pcapng_path(self) -> Optional[Path]:
        return self._pcapng_path

    @classmethod
    def probe(cls) -> BackendInfo:
        from modules.packet_analyzer.capture.interfaces import pktmon_exe

        exe = pktmon_exe()
        win_build = getattr(sys.getwindowsversion(), "build", 0) if sys.platform == "win32" else 0
        avail = os.path.isfile(exe) and win_build >= 19041
        detail = (
            "Built-in Windows 10/11 packet monitor (zero driver install, captures Windows Firewall/WFP drops)."
            if avail
            else "Requires Windows 10 build 19041+ with PktMon.exe."
        )
        return BackendInfo(
            tier=cls.tier,
            id=cls.backend_id,
            display_name=cls.display_name,
            available=avail,
            requires_admin=True,
            detail=detail,
            binary_path=exe if avail else "",
            supports_bpf=False,
            supports_l2=True,
        )

    @staticmethod
    def _run_pktmon(args: list[str], timeout: int = 10) -> subprocess.CompletedProcess:
        from modules.packet_analyzer.capture.interfaces import pktmon_exe

        return subprocess.run(
            [pktmon_exe(), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
        )

    def _cleanup_stale_session(self) -> None:
        try:
            st = self._run_pktmon(["status"], timeout=5)
            if "running" in (st.stdout or "").lower():
                self._run_pktmon(["stop"], timeout=10)
            self._run_pktmon(["filter", "remove"], timeout=5)
        except Exception:
            logger.warning("_cleanup_stale_session: _run_pktmon() failed", exc_info=True)

    def start(
        self,
        options: CaptureOptions,
        on_batch: Callable[[list[RawPacket]], None],
        on_status: Optional[Callable[[str], None]] = None,
    ) -> None:
        if not is_admin():
            raise PermissionError("Windows PktMon live capture requires Run as administrator.")
        self._stop_evt.clear()
        self._cleanup_stale_session()

        self._temp_dir = _capture_temp_dir()
        etl_path = self._temp_dir / "wct_capture.etl"
        pcapng_path = self._temp_dir / "wct_capture.pcapng"
        self._pcapng_path = pcapng_path

        cmd = [
            "start",
            "--capture",
            "--pkt-size",
            "0",
            "--log-mode",
            "circular",
            "--file-size",
            "256",
            "--file-name",
            str(etl_path),
        ]
        if options.capture_drops_all_layers:
            cmd.extend(["--type", "all"])
        elif options.interface.pktmon_id:
            cmd.extend(["--comp", options.interface.pktmon_id, "--type", "all"])
        else:
            cmd.extend(["--comp", "nics", "--type", "all"])

        res = self._run_pktmon(cmd, timeout=10)
        if res.returncode != 0:
            raise RuntimeError(f"PktMon failed to start: {(res.stderr or res.stdout).strip()}")
        self._active = True

        mapper = ProcessMapper() if options.resolve_processes else None
        started_at = time.monotonic()
        try:
            while not self._stop_evt.is_set():
                if mapper is not None:
                    mapper.refresh(force=False)
                elapsed = time.monotonic() - started_at
                if options.max_seconds > 0 and elapsed >= options.max_seconds:
                    break
                if on_status:
                    on_status(f"Capturing via Windows PktMon ({elapsed:.0f}s) — click Stop to inspect packets...")
                time.sleep(0.5)
        finally:
            self.stop()

        if etl_path.is_file() and etl_path.stat().st_size > 0:
            if on_status:
                on_status("Converting PktMon ETL trace to PCAPNG...")
            conv = self._run_pktmon(["etl2pcap", str(etl_path), "--out", str(pcapng_path)], timeout=60)
            if conv.returncode != 0:
                conv = self._run_pktmon(["etl2pcap", str(etl_path), "-o", str(pcapng_path)], timeout=60)
            if pcapng_path.is_file() and pcapng_path.stat().st_size > 0:
                packets = list(read_capture_file(pcapng_path))
                if not options.capture_drops_all_layers:
                    packets = deduplicate_pktmon_packets(packets)
                if options.max_packets > 0:
                    packets = packets[: options.max_packets]
                if mapper is not None:
                    for rp in packets:
                        if rp.process_pid < 0:
                            rp.process_pid, rp.process_name = _attribute_raw_packet(
                                rp.raw_bytes, rp.link_type, mapper
                            )
                if packets:
                    on_batch(packets)
            try:
                etl_path.unlink(missing_ok=True)
            except OSError:
                logger.debug("start: OSError ignored", exc_info=True)

    def stop(self) -> None:
        self._stop_evt.set()
        if self._active:
            self._active = False
            try:
                self._run_pktmon(["stop"], timeout=10)
                self._run_pktmon(["filter", "remove"], timeout=5)
            except Exception as exc:
                logger.warning("PktMon stop error: %s", exc)


# ---------------------------------------------------------------------------
# Tier 3: Scapy + Npcap
# ---------------------------------------------------------------------------
class ScapyBackend(CaptureBackend):
    tier = 3
    backend_id = "scapy"
    display_name = "Scapy + Npcap (Live L2)"

    def __init__(self) -> None:
        self._stop_evt = threading.Event()
        self._sniffer = None

    @classmethod
    def probe(cls) -> BackendInfo:
        npcap_ok, admin_only = _npcap_installed()
        scapy_ok = False
        if npcap_ok:
            try:
                import importlib.util

                scapy_ok = importlib.util.find_spec("scapy") is not None
            except Exception:
                logger.warning("probe: falling back after an error", exc_info=True)
                scapy_ok = False
        avail = bool(npcap_ok and scapy_ok)
        return BackendInfo(
            tier=cls.tier,
            id=cls.backend_id,
            display_name=cls.display_name,
            available=avail,
            requires_admin=admin_only,
            detail="Live Layer-2 capture using Scapy AsyncSniffer + Npcap."
            if avail
            else "Requires Npcap driver and scapy.",
            supports_bpf=True,
            supports_l2=True,
        )

    def start(
        self,
        options: CaptureOptions,
        on_batch: Callable[[list[RawPacket]], None],
        on_status: Optional[Callable[[str], None]] = None,
    ) -> None:
        from scapy.sendrecv import AsyncSniffer

        self._stop_evt.clear()
        mapper = ProcessMapper() if options.resolve_processes else None
        buf: list[RawPacket] = []
        buf_lock = threading.Lock()
        count = 0

        def _handle(pkt) -> None:
            nonlocal count
            raw = bytes(pkt)
            pid, pname = _attribute_raw_packet(raw, 1, mapper)
            rp = RawPacket(
                timestamp=float(getattr(pkt, "time", time.time())),
                raw_bytes=raw,
                orig_length=len(raw),
                link_type=1,
                process_pid=pid,
                process_name=pname,
            )
            with buf_lock:
                buf.append(rp)
                count += 1

        kwargs = {
            "iface": options.interface.name,
            "prn": _handle,
            "store": False,
        }
        if options.bpf_filter.strip():
            kwargs["filter"] = options.bpf_filter.strip()

        self._sniffer = AsyncSniffer(**kwargs)
        self._sniffer.start()
        started_at = time.monotonic()
        if on_status:
            on_status(f"Live capturing on {options.interface.name} via Scapy + Npcap...")

        try:
            while not self._stop_evt.is_set():
                time.sleep(0.15)
                with buf_lock:
                    if buf:
                        chunk = buf[:]
                        buf.clear()
                    else:
                        chunk = []
                if chunk:
                    on_batch(chunk)
                if options.max_packets > 0 and count >= options.max_packets:
                    break
                if options.max_seconds > 0 and (time.monotonic() - started_at) >= options.max_seconds:
                    break
        finally:
            self.stop()
            with buf_lock:
                if buf:
                    on_batch(buf[:])
                    buf.clear()

    def stop(self) -> None:
        self._stop_evt.set()
        sniffer = self._sniffer
        self._sniffer = None
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:
                logger.warning("stop: stop() failed", exc_info=True)


# ---------------------------------------------------------------------------
# Tier 4: Pure-Stdlib Windows Raw Socket (SIO_RCVALL, IPv4 L3)
# ---------------------------------------------------------------------------
class RawSocketBackend(CaptureBackend):
    tier = 4
    backend_id = "raw_socket"
    display_name = "Windows Raw Socket (IPv4 L3)"
    requires_admin = True

    def __init__(self) -> None:
        self._stop_evt = threading.Event()
        self._sock: Optional[socket.socket] = None

    @classmethod
    def probe(cls) -> BackendInfo:
        avail = sys.platform == "win32" and hasattr(socket, "SIO_RCVALL")
        return BackendInfo(
            tier=cls.tier,
            id=cls.backend_id,
            display_name=cls.display_name,
            available=avail,
            requires_admin=True,
            detail="Zero-dependency Windows IPv4 live capture (Admin required; Layer-3 IPv4 only, no Ethernet/ARP).",
            supports_bpf=False,
            supports_l2=False,
        )

    def start(
        self,
        options: CaptureOptions,
        on_batch: Callable[[list[RawPacket]], None],
        on_status: Optional[Callable[[str], None]] = None,
    ) -> None:
        if not is_admin():
            raise PermissionError("Windows Raw Socket capture requires Run as administrator.")
        bind_ip = options.interface.ipv4
        if not bind_ip:
            raise ValueError(
                f"Interface '{options.interface.name}' has no IPv4 address for Raw Socket capture."
            )

        self._stop_evt.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        self._sock = sock
        mapper = ProcessMapper() if options.resolve_processes else None

        try:
            sock.bind((bind_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            sock.settimeout(0.2)

            if on_status:
                on_status(f"Live capturing IPv4 on {options.interface.name} ({bind_ip})...")

            batch: list[RawPacket] = []
            last_flush = time.monotonic()
            started_at = last_flush
            count = 0

            while not self._stop_evt.is_set():
                now = time.monotonic()
                if options.max_seconds > 0 and (now - started_at) >= options.max_seconds:
                    break
                if options.max_packets > 0 and count >= options.max_packets:
                    break
                try:
                    raw, _addr = sock.recvfrom(65535)
                    pid, pname = -1, ""
                    if mapper and len(raw) >= 24:
                        ihl = (raw[0] & 0x0F) * 4
                        proto_num = raw[9]
                        if proto_num in (6, 17) and len(raw) >= ihl + 4:
                            s_ip = socket.inet_ntoa(raw[12:16])
                            d_ip = socket.inet_ntoa(raw[16:20])
                            s_port = (raw[ihl] << 8) | raw[ihl + 1]
                            d_port = (raw[ihl + 2] << 8) | raw[ihl + 3]
                            pid, pname = mapper.lookup(
                                "TCP" if proto_num == 6 else "UDP",
                                s_ip,
                                s_port,
                                d_ip,
                                d_port,
                            )
                    batch.append(
                        RawPacket(
                            timestamp=time.time(),
                            raw_bytes=raw,
                            orig_length=len(raw),
                            link_type=101,  # LINKTYPE_RAW (IPv4)
                            process_pid=pid,
                            process_name=pname,
                        )
                    )
                    count += 1
                except socket.timeout:
                    logger.debug("start: socket.timeout ignored", exc_info=True)
                except OSError:
                    logger.debug("start: OSError ignored", exc_info=True)
                    break

                if batch and (len(batch) >= 64 or (now - last_flush) >= 0.15):
                    on_batch(batch)
                    batch = []
                    last_flush = now

            if batch:
                on_batch(batch)
        finally:
            try:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except Exception:
                logger.warning("start: ioctl() failed", exc_info=True)
            try:
                sock.close()
            except Exception:
                logger.warning("start: close() failed", exc_info=True)
            self._sock = None

    def stop(self) -> None:
        self._stop_evt.set()


# ---------------------------------------------------------------------------
# Capture Manager (Probing + Active Lifecycle + atexit Safety)
# ---------------------------------------------------------------------------
_ALL_BACKENDS: tuple[type[CaptureBackend], ...] = (
    TsharkBackend,
    PktMonBackend,
    ScapyBackend,
    RawSocketBackend,
)


class CaptureManager:
    """Probes available backends, manages the active session, and guarantees teardown."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_backend: Optional[CaptureBackend] = None
        atexit.register(self.stop_active)

    def probe_all(self) -> list[BackendInfo]:
        return [cls.probe() for cls in _ALL_BACKENDS]

    def select_best(self) -> BackendInfo:
        probed = self.probe_all()
        for info in probed:
            if info.available:
                return info
        return probed[-1]

    def create_backend(self, backend_id: Optional[str] = None) -> CaptureBackend:
        if backend_id:
            for cls in _ALL_BACKENDS:
                if cls.backend_id == backend_id:
                    return cls()
        best = self.select_best()
        for cls in _ALL_BACKENDS:
            if cls.backend_id == best.id:
                return cls()
        return RawSocketBackend()

    def run_capture(
        self,
        backend: CaptureBackend,
        options: CaptureOptions,
        on_batch: Callable[[list[RawPacket]], None],
        on_status: Optional[Callable[[str], None]] = None,
    ) -> None:
        with self._lock:
            self._active_backend = backend
        try:
            backend.start(options, on_batch=on_batch, on_status=on_status)
        finally:
            backend.stop()
            with self._lock:
                if self._active_backend is backend:
                    self._active_backend = None

    def stop_active(self) -> None:
        with self._lock:
            backend = self._active_backend
        if backend is not None:
            try:
                backend.stop()
            except Exception:
                logger.warning("stop_active: stop() failed", exc_info=True)
