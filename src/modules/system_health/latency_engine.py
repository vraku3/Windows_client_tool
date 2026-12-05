"""DPC / ISR Latency & Platform Timer Investigator Engine.

Provides real-time diagnostic insight into:
1. Windows kernel timer resolution (NtQueryTimerResolution): Current resolution (0.5ms - 15.625ms).
2. Hardware clock source (QueryPerformanceFrequency): Invariant TSC vs HPET vs ACPI PM.
3. Kernel interrupt & DPC distribution (NtQuerySystemInformation SystemInterruptInformation):
   Per-core DPC counts, rates, and core imbalances.
4. Kernel execution latency & micro-stutter sampling (QPC high-resolution jitter analysis):
   Detects micro-stutter spikes (>1000us) that cause game frame pacing hitches and audio crackling.

Qt-free, testable on any machine.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes
from datetime import datetime
import logging
import os
import subprocess
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from core.windows_utils import system_root

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows
    winreg = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_CREATE_WAITABLE_TIMER_HIGH_RESOLUTION = 0x00000002
_TIMER_ALL_ACCESS = 0x001F0003
_MSI_TARGET_CLASSES = frozenset({"display", "net", "scsiadapter", "usb", "media"})
_MSI_CLASS_GUID_MAP = {
    "{4d36e968-e325-11ce-bfc1-08002be10318}": "Display",
    "{4d36e972-e325-11ce-bfc1-08002be10318}": "Net",
    "{4d36e97b-e325-11ce-bfc1-08002be10318}": "SCSIAdapter",
    "{36fc9e60-c465-11cf-8056-444553540000}": "USB",
    "{4d36e96c-e325-11ce-bfc1-08002be10318}": "MEDIA",
}
_LATENCY_DRIVER_SERVICES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("GPU", ("amdkmdag", "amdkmdap", "nvlddmkm", "igdkmd64", "igdkmdn64", "dxgkrnl")),
    ("Network", ("ndis", "rt640x64", "rt25cx21x64", "rtcx21x64", "e1dexpress", "e2fn", "Netwtw10", "Netwtw12", "Netwtw14")),
    ("Storage", ("stornvme", "storport", "storahci")),
    ("USB", ("USBXHCI", "usbhub3")),
    ("Audio", ("HDAudBus", "IntcAzAudAddService", "usbaudio")),
    ("Anti-Cheat", ("vgk", "EasyAntiCheat_EOS", "BEDaisy")),
)


def _is_admin() -> bool:
    """Return True if the current process is elevated (Administrator)."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        logger.warning("_is_admin: falling back after an error", exc_info=True)
        return False


@dataclass
class TimerResolutionInfo:
    min_resolution_ms: float
    max_resolution_ms: float
    current_resolution_ms: float
    is_high_resolution: bool
    verdict: str


@dataclass
class QpcClockInfo:
    frequency_hz: int
    frequency_mhz: float
    clock_source: str
    is_hpet: bool
    verdict: str


@dataclass
class CoreInterruptStat:
    core_index: int
    dpc_count: int
    dpc_rate: int
    dpc_bypass_count: int


@dataclass
class SystemInterruptStats:
    total_dpc_count: int
    total_dpc_rate: int
    core_count: int
    cores: List[CoreInterruptStat] = field(default_factory=list)
    imbalanced_core: Optional[int] = None
    distribution_note: str = ""


@dataclass
class LatencySampleResult:
    duration_seconds: float
    samples_count: int
    max_latency_us: float
    avg_latency_us: float
    stutter_spikes_1000us: int
    severe_spikes_2000us: int
    verdict: str
    status: str  # "clean", "warning", "critical"
    p50_us: float = 0.0
    p95_us: float = 0.0
    p99_us: float = 0.0
    used_high_res_timer: bool = False
    cancelled: bool = False


LatencySampleReport = LatencySampleResult


@dataclass
class BcdTimerConfig:
    available: bool
    useplatformclock: Optional[str] = None
    disabledynamictick: Optional[str] = None
    tscsyncpolicy: Optional[str] = None
    useplatformtick: Optional[str] = None
    reason: str = ""
    verdict: str = ""


@dataclass
class MsiDeviceEntry:
    device_name: str
    device_class: str
    msi_supported: Optional[bool]
    message_limit: Optional[int] = None
    instance_path: str = ""


@dataclass
class LatencyDriverInfo:
    service_name: str
    category: str
    file_name: str
    version: str
    modified_date: str
    image_path: str


@dataclass
class LatencyHealthReport:
    timer: TimerResolutionInfo
    clock: QpcClockInfo
    interrupts: SystemInterruptStats
    sample: Optional[LatencySampleResult] = None
    summary: str = ""


class _SystemInterruptInformation(ctypes.Structure):
    _fields_ = [
        ("ContextSwitches", ctypes.c_ulong),
        ("DpcCount", ctypes.c_ulong),
        ("DpcRate", ctypes.c_ulong),
        ("TimeIncrement", ctypes.c_ulong),
        ("DpcBypassCount", ctypes.c_ulong),
        ("ApcBypassCount", ctypes.c_ulong),
    ]


def get_timer_resolution() -> TimerResolutionInfo:
    """Query current Windows kernel timer resolution via NtQueryTimerResolution."""
    if os.name != "nt":
        return TimerResolutionInfo(15.625, 0.5, 1.0, True, "Synthetic Non-Windows")

    min_res = ctypes.c_ulong()
    max_res = ctypes.c_ulong()
    cur_res = ctypes.c_ulong()

    try:
        ntdll = ctypes.WinDLL("ntdll")
        status = ntdll.NtQueryTimerResolution(
            ctypes.byref(min_res),
            ctypes.byref(max_res),
            ctypes.byref(cur_res),
        )
        if status != 0:
            raise OSError(f"NtQueryTimerResolution failed with status 0x{status:X}")

        # Values are in 100-nanosecond units (10,000 units = 1 ms)
        min_ms = min_res.value / 10000.0
        max_ms = max_res.value / 10000.0
        cur_ms = cur_res.value / 10000.0
    except Exception as exc:
        logger.warning("Could not query NtQueryTimerResolution: %s", exc)
        return TimerResolutionInfo(15.625, 0.5, 15.625, False, f"Could not query: {exc}")

    is_high = (cur_ms <= 1.05)
    if cur_ms >= 15.0:
        verdict = f"{cur_ms:.3f} ms — Standard Windows Default (Power-saving mode)"
    elif cur_ms <= 0.55:
        verdict = f"{cur_ms:.3f} ms — Maximum High-Resolution (Pinned to 0.5 ms)"
    elif cur_ms <= 1.05:
        verdict = f"{cur_ms:.3f} ms — High-Resolution (1.0 ms requested by active app/game)"
    else:
        verdict = f"{cur_ms:.3f} ms — Custom Resolution"

    return TimerResolutionInfo(
        min_resolution_ms=round(min_ms, 3),
        max_resolution_ms=round(max_ms, 3),
        current_resolution_ms=round(cur_ms, 3),
        is_high_resolution=is_high,
        verdict=verdict,
    )


def get_qpc_clock_info() -> QpcClockInfo:
    """Query QueryPerformanceFrequency and identify the underlying platform clock source."""
    if os.name != "nt":
        return QpcClockInfo(10000000, 10.0, "Invariant TSC (Optimal)", False, "10.0 MHz - Optimal Invariant TSC")

    freq = ctypes.c_int64()
    try:
        ctypes.windll.kernel32.QueryPerformanceFrequency(ctypes.byref(freq))
        f_hz = freq.value
    except Exception as exc:
        logger.warning("Could not query QueryPerformanceFrequency: %s", exc)
        return QpcClockInfo(0, 0.0, "Unknown", False, f"Could not query: {exc}")

    f_mhz = round(f_hz / 1_000_000.0, 3)

    # 10.0 MHz is modern Invariant TSC
    # ~14.318 MHz is HPET
    # ~3.579 MHz is ACPI PM Timer
    if 9.9 <= f_mhz <= 10.1:
        src = "Invariant TSC (Optimal)"
        is_hpet = False
        verdict = f"{f_mhz:.3f} MHz — Invariant TSC (Low overhead, lowest jitter)"
    elif 14.0 <= f_mhz <= 14.5:
        src = "HPET (High Precision Event Timer)"
        is_hpet = True
        verdict = (
            f"{f_mhz:.3f} MHz — HPET Active. Warning: Forced HPET increases QPC call "
            "overhead and can cause frame pacing micro-stutter in games."
        )
    elif 3.5 <= f_mhz <= 3.7:
        src = "ACPI Power Management Timer"
        is_hpet = False
        verdict = f"{f_mhz:.3f} MHz — ACPI PM Timer (Legacy timer, slow read overhead)"
    else:
        src = f"Custom Hardware Timer ({f_mhz:.3f} MHz)"
        is_hpet = False
        verdict = f"{f_mhz:.3f} MHz — Custom platform timer"

    return QpcClockInfo(
        frequency_hz=f_hz,
        frequency_mhz=f_mhz,
        clock_source=src,
        is_hpet=is_hpet,
        verdict=verdict,
    )


def get_system_interrupt_stats() -> SystemInterruptStats:
    """Query per-core DPC counts and rates via NtQuerySystemInformation (SystemInterruptInformation = 23)."""
    n_cpus = os.cpu_count() or 1
    if os.name != "nt":
        return SystemInterruptStats(0, 0, n_cpus, [], None, "Synthetic non-Windows environment")

    buf_type = _SystemInterruptInformation * n_cpus
    buf = buf_type()
    ret_len = ctypes.c_ulong()

    try:
        ntdll = ctypes.WinDLL("ntdll")
        status = ntdll.NtQuerySystemInformation(
            23,  # SystemInterruptInformation
            ctypes.byref(buf),
            ctypes.sizeof(buf),
            ctypes.byref(ret_len),
        )
        if status != 0:
            raise OSError(f"NtQuerySystemInformation(23) failed with 0x{status:X}")
    except Exception as exc:
        logger.warning("Could not query SystemInterruptInformation: %s", exc)
        return SystemInterruptStats(0, 0, n_cpus, [], None, f"Could not read: {exc}")

    cores: List[CoreInterruptStat] = []
    tot_dpcs = 0
    tot_rate = 0

    for i in range(n_cpus):
        info = buf[i]
        tot_dpcs += info.DpcCount
        tot_rate += info.DpcRate
        cores.append(CoreInterruptStat(
            core_index=i,
            dpc_count=info.DpcCount,
            dpc_rate=info.DpcRate,
            dpc_bypass_count=info.DpcBypassCount,
        ))

    imbalanced_core = None
    note = "Evenly distributed across cores"
    if tot_dpcs > 100000:
        for c in cores:
            if c.dpc_count > (tot_dpcs * 0.75):
                imbalanced_core = c.core_index
                note = f"Core {c.core_index} handles {int(c.dpc_count / tot_dpcs * 100)}% of all system DPCs"
                break

    return SystemInterruptStats(
        total_dpc_count=tot_dpcs,
        total_dpc_rate=tot_rate,
        core_count=n_cpus,
        cores=cores,
        imbalanced_core=imbalanced_core,
        distribution_note=note,
    )


def _percentile(sorted_vals: List[float], pct: float) -> float:
    """Compute linear-interpolated percentile from a pre-sorted list."""
    if not sorted_vals:
        return 0.0
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])


def _get_system_exe(exe_name: str) -> str:
    """Resolve an executable inside System32 without PATH lookup."""
    try:
        buf = ctypes.create_unicode_buffer(260)
        length = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
        if 0 < length < len(buf):
            path = os.path.join(buf.value, exe_name)
            if os.path.isfile(path):
                return path
    except Exception:
        logger.warning("_get_system_exe: create_unicode_buffer() failed", exc_info=True)
    return exe_name


def sample_kernel_latency(
    duration_seconds: float = 3.0,
    callback: Optional[Callable[[int], None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    *,
    duration_sec: Optional[float] = None,
    progress_cb: Optional[Callable[[int], None]] = None,
) -> LatencySampleResult:
    """Measure real-time kernel scheduling jitter and DPC execution interruptions.

    Uses a Windows high-resolution waitable timer (CREATE_WAITABLE_TIMER_HIGH_RESOLUTION)
    so 1.0 ms probes are not distorted by Windows' default 15.625 ms tick granularity.
    Falls back cleanly to time.sleep(0.001) subtracting the baseline timer period if
    CreateWaitableTimerExW is unavailable.

    Spikes > 1000 us (1 ms) directly correlate with desktop/game micro-stutter and audio crackling.
    """
    duration = duration_sec if duration_sec is not None else duration_seconds
    cb = progress_cb if progress_cb is not None else callback

    if os.name != "nt":
        return LatencySampleResult(
            duration_seconds=duration,
            samples_count=100,
            max_latency_us=120.0,
            avg_latency_us=45.0,
            stutter_spikes_1000us=0,
            severe_spikes_2000us=0,
            verdict="Clean — synthetic non-Windows environment",
            status="clean",
            p50_us=40.0,
            p95_us=95.0,
            p99_us=115.0,
            used_high_res_timer=False,
            cancelled=False,
        )

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    qpc = kernel32.QueryPerformanceCounter
    qpc.argtypes = [ctypes.POINTER(ctypes.c_int64)]
    qpc.restype = ctypes.wintypes.BOOL

    qpf = kernel32.QueryPerformanceFrequency
    qpf.argtypes = [ctypes.POINTER(ctypes.c_int64)]
    qpf.restype = ctypes.wintypes.BOOL

    freq = ctypes.c_int64()
    qpf(ctypes.byref(freq))
    f_hz = freq.value
    if f_hz <= 0:
        return LatencySampleResult(0, 0, 0, 0, 0, 0, "QueryPerformanceFrequency unavailable", "warning")

    # Configure high-resolution waitable timer prototypes on our private kernel32 instance
    timer_handle = None
    used_high_res = False
    try:
        create_timer = kernel32.CreateWaitableTimerExW
        create_timer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.wintypes.DWORD,
            ctypes.wintypes.DWORD,
        ]
        create_timer.restype = ctypes.wintypes.HANDLE

        set_timer = kernel32.SetWaitableTimer
        set_timer.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.POINTER(ctypes.c_int64),
            ctypes.wintypes.LONG,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.wintypes.BOOL,
        ]
        set_timer.restype = ctypes.wintypes.BOOL

        wait_single = kernel32.WaitForSingleObject
        wait_single.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.DWORD]
        wait_single.restype = ctypes.wintypes.DWORD

        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [ctypes.wintypes.HANDLE]
        close_handle.restype = ctypes.wintypes.BOOL

        h = create_timer(None, None, _CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, _TIMER_ALL_ACCESS)
        if h:
            timer_handle = h
            used_high_res = True
    except Exception as exc:
        logger.debug("CreateWaitableTimerExW unavailable, falling back to sleep: %s", exc)
        timer_handle = None
        used_high_res = False

    if used_high_res:
        baseline_us = 1000.0  # 1.0 ms relative wait (-10000 in 100-ns units)
    else:
        timer_info = get_timer_resolution()
        baseline_us = max(1000.0, timer_info.current_resolution_ms * 1000.0)

    due_time = ctypes.c_int64(-10000)  # -10000 * 100ns = 1.0 ms relative
    target_sleep_s = 0.001

    c_prev = ctypes.c_int64()
    c_cur = ctypes.c_int64()

    max_latency_us = 0.0
    total_jitter_us = 0.0
    jitters: List[float] = []
    samples = 0
    spikes_1000 = 0
    spikes_2000 = 0
    cancelled = False

    last_pct = 0
    start_t = time.perf_counter()
    t_end = start_t + duration

    try:
        while time.perf_counter() < t_end:
            if is_cancelled is not None and is_cancelled():
                cancelled = True
                break

            qpc(ctypes.byref(c_prev))
            if used_high_res and timer_handle:
                if not set_timer(timer_handle, ctypes.byref(due_time), 0, None, None, False):
                    # Unexpected failure mid-run: fall back cleanly
                    time.sleep(target_sleep_s)
                else:
                    wait_single(timer_handle, 5000)
            else:
                time.sleep(target_sleep_s)

            qpc(ctypes.byref(c_cur))
            diff_us = ((c_cur.value - c_prev.value) * 1_000_000.0) / f_hz
            jitter_us = max(0.0, diff_us - baseline_us)

            jitters.append(jitter_us)
            if jitter_us > max_latency_us:
                max_latency_us = jitter_us
            if jitter_us >= 2000.0:
                spikes_2000 += 1
                spikes_1000 += 1
            elif jitter_us >= 1000.0:
                spikes_1000 += 1

            total_jitter_us += jitter_us
            samples += 1

            if cb and duration > 0:
                pct = int(((time.perf_counter() - start_t) / duration) * 100)
                if pct != last_pct and pct <= 100:
                    cb(pct)
                    last_pct = pct
    finally:
        if timer_handle:
            try:
                close_handle(timer_handle)
            except Exception:
                logger.warning("sample_kernel_latency: close_handle() failed", exc_info=True)

    avg_us = (total_jitter_us / samples) if samples > 0 else 0.0
    jitters.sort()
    p50_us = round(_percentile(jitters, 50.0), 1)
    p95_us = round(_percentile(jitters, 95.0), 1)
    p99_us = round(_percentile(jitters, 99.0), 1)

    if max_latency_us < 500.0:
        verdict = f"Excellent ({max_latency_us:.1f} µs max) — real-time audio and game frame pacing stable."
        status = "clean"
    elif max_latency_us < 1000.0:
        verdict = f"Good ({max_latency_us:.1f} µs max) — suitable for normal desktop and gaming use."
        status = "clean"
    elif max_latency_us < 2000.0:
        verdict = (
            f"Warning ({max_latency_us:.1f} µs max, {spikes_1000} spike(s)) — DPC latency delays "
            "detected (>1000 µs). May cause occasional frame drops or audio stutter."
        )
        status = "warning"
    else:
        verdict = (
            f"Critical ({max_latency_us:.1f} µs max, {spikes_2000} severe spike(s)) — driver DPC execution "
            "exceeds 2000 µs! Frame pacing hitching and audio dropouts expected."
        )
        status = "critical"

    if cancelled:
        verdict = f"(Cancelled early) {verdict}"

    return LatencySampleResult(
        duration_seconds=duration,
        samples_count=samples,
        max_latency_us=round(max_latency_us, 1),
        avg_latency_us=round(avg_us, 1),
        stutter_spikes_1000us=spikes_1000,
        severe_spikes_2000us=spikes_2000,
        verdict=verdict,
        status=status,
        p50_us=p50_us,
        p95_us=p95_us,
        p99_us=p99_us,
        used_high_res_timer=used_high_res,
        cancelled=cancelled,
    )


def read_bcd_timer_flags() -> BcdTimerConfig:
    """Read Windows BCD platform timer flags via `bcdedit.exe /enum {current}`.

    Parses `useplatformclock`, `disabledynamictick`, `tscsyncpolicy`, and `useplatformtick`.
    If unelevated or access is denied, returns `available=False` with an explicit reason
    rather than guessing defaults.
    """
    if os.name != "nt":
        return BcdTimerConfig(available=False, reason="Not supported on non-Windows")

    bcdedit_path = _get_system_exe("bcdedit.exe")
    try:
        proc = subprocess.run(
            [bcdedit_path, "/enum", "{current}"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception as exc:
        logger.warning("Could not execute bcdedit.exe: %s", exc)
        return BcdTimerConfig(available=False, reason=f"Failed to run bcdedit.exe: {exc}")

    combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).lower()
    if proc.returncode != 0:
        if (
            "access is denied" in combined
            or "could not be opened" in combined
            or "administrator" in combined
            or "privilege" in combined
            or not _is_admin()
        ):
            return BcdTimerConfig(
                available=False,
                reason="Requires administrator privileges to read BCD",
            )
        err_msg = (proc.stderr or proc.stdout or "").strip() or f"bcdedit exited with code {proc.returncode}"
        return BcdTimerConfig(available=False, reason=err_msg)

    stdout = proc.stdout or ""
    if not stdout.strip():
        return BcdTimerConfig(available=False, reason="bcdedit returned empty output")

    found: dict[str, str] = {}
    target_keys = ("useplatformclock", "disabledynamictick", "tscsyncpolicy", "useplatformtick")
    for line in stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            key = parts[0].lower()
            if key in target_keys:
                found[key] = parts[1].strip()

    use_platform_clock = found.get("useplatformclock")
    disable_dynamic_tick = found.get("disabledynamictick")
    tsc_sync_policy = found.get("tscsyncpolicy")
    use_platform_tick = found.get("useplatformtick")

    if use_platform_clock and use_platform_clock.lower() == "yes":
        verdict = "Warning: useplatformclock=Yes forces HPET and can increase QPC overhead/stutter."
    elif use_platform_tick and use_platform_tick.lower() == "yes":
        verdict = "Note: useplatformtick=Yes disables synthetic timer ticks."
    else:
        verdict = "Optimal: Default Windows BCD timer configuration (no forced HPET)."

    return BcdTimerConfig(
        available=True,
        useplatformclock=use_platform_clock,
        disabledynamictick=disable_dynamic_tick,
        tscsyncpolicy=tsc_sync_policy,
        useplatformtick=use_platform_tick,
        reason="",
        verdict=verdict,
    )


def _clean_device_desc(desc: str) -> str:
    """Strip Windows INF/driver indirect resource prefixes and expand `%1..%N` templates."""
    s = desc.strip()
    if s.startswith("@") and ";" in s:
        parts = s.split(";")
        if len(parts) >= 3 and parts[-1].startswith("(") and parts[-1].endswith(")"):
            template = parts[1].strip()
            args = [a.strip() for a in parts[-1][1:-1].split(",")]
            for i, arg in enumerate(args, start=1):
                template = template.replace(f"%{i}", arg)
            return template
        return parts[-1].strip()
    return s


def _query_reg_value(key, name: str):
    """Read a registry value, returning None if absent or unreadable."""
    try:
        val, _ = winreg.QueryValueEx(key, name)
        return val
    except OSError:
        return None


def audit_msi_mode() -> List[MsiDeviceEntry]:
    """Read-only winreg scan of PCI devices for Message-Signaled Interrupts (MSI) status.

    Audits Display, Net, SCSIAdapter, USB, and MEDIA class PCI devices under
    HKLM\\SYSTEM\\CurrentControlSet\\Enum\\PCI (no elevation required).
    """
    if os.name != "nt" or winreg is None:
        return []

    entries: List[MsiDeviceEntry] = []
    pci_root_path = r"SYSTEM\CurrentControlSet\Enum\PCI"

    try:
        pci_root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, pci_root_path, 0, winreg.KEY_READ)
    except OSError as exc:
        logger.warning("Could not open HKLM\\%s: %s", pci_root_path, exc)
        return []

    try:
        dev_idx = 0
        while True:
            try:
                dev_key_name = winreg.EnumKey(pci_root, dev_idx)
            except OSError:
                logger.debug("audit_msi_mode: OSError ignored", exc_info=True)
                break
            dev_idx += 1

            try:
                dev_key = winreg.OpenKey(pci_root, dev_key_name, 0, winreg.KEY_READ)
            except OSError:
                logger.debug("audit_msi_mode: OSError ignored", exc_info=True)
                continue

            try:
                inst_idx = 0
                while True:
                    try:
                        inst_name = winreg.EnumKey(dev_key, inst_idx)
                    except OSError:
                        logger.debug("audit_msi_mode: OSError ignored", exc_info=True)
                        break
                    inst_idx += 1

                    try:
                        inst_key = winreg.OpenKey(dev_key, inst_name, 0, winreg.KEY_READ)
                    except OSError:
                        logger.debug("audit_msi_mode: OSError ignored", exc_info=True)
                        continue

                    try:
                        dev_class = _query_reg_value(inst_key, "Class")
                        if not isinstance(dev_class, str) or dev_class.lower() not in _MSI_TARGET_CLASSES:
                            class_guid = _query_reg_value(inst_key, "ClassGUID")
                            if isinstance(class_guid, str):
                                dev_class = _MSI_CLASS_GUID_MAP.get(class_guid.strip().lower())
                            else:
                                dev_class = None
                        if not dev_class:
                            continue

                        friendly = _query_reg_value(inst_key, "FriendlyName")
                        desc = _query_reg_value(inst_key, "DeviceDesc")
                        if isinstance(friendly, str) and friendly.strip():
                            device_name = _clean_device_desc(friendly)
                        elif isinstance(desc, str) and desc.strip():
                            device_name = _clean_device_desc(desc)
                        else:
                            device_name = dev_key_name

                        msi_supported: Optional[bool] = None
                        message_limit: Optional[int] = None
                        msi_subpath = r"Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
                        try:
                            msi_key = winreg.OpenKey(inst_key, msi_subpath, 0, winreg.KEY_READ)
                            try:
                                msi_val = _query_reg_value(msi_key, "MSISupported")
                                if isinstance(msi_val, int):
                                    msi_supported = bool(msi_val)
                                limit_val = _query_reg_value(msi_key, "MessageNumberLimit")
                                if isinstance(limit_val, int):
                                    message_limit = limit_val
                            finally:
                                winreg.CloseKey(msi_key)
                        except OSError:
                            logger.debug("audit_msi_mode: OSError ignored", exc_info=True)

                        entries.append(
                            MsiDeviceEntry(
                                device_name=device_name,
                                device_class=dev_class,
                                msi_supported=msi_supported,
                                message_limit=message_limit,
                                instance_path=f"PCI\\{dev_key_name}\\{inst_name}",
                            )
                        )
                    finally:
                        winreg.CloseKey(inst_key)
            finally:
                winreg.CloseKey(dev_key)
    finally:
        winreg.CloseKey(pci_root)

    entries.sort(key=lambda e: (e.device_class.lower(), e.device_name.lower()))
    return entries


def set_pci_msi_mode(instance_path: str, enabled: bool) -> Tuple[bool, str]:
    """Enable or disable Message-Signaled Interrupts (MSI) for a PCI device instance.

    Writes ``MSISupported`` (REG_DWORD 1 or 0) under
    ``HKLM\\SYSTEM\\CurrentControlSet\\Enum\\<instance_path>\\Device Parameters\\
    Interrupt Management\\MessageSignaledInterruptProperties``.
    Requires Administrator privileges.
    """
    if os.name != "nt" or winreg is None:
        return (False, "MSI-Mode configuration is only supported on Windows.")

    cleaned = instance_path.strip() if isinstance(instance_path, str) else ""
    if not cleaned or not cleaned.upper().startswith("PCI\\") or ".." in cleaned:
        return (False, f"Invalid PCI device instance path: {instance_path!r}")

    reg_path = (
        rf"SYSTEM\CurrentControlSet\Enum\{cleaned}"
        r"\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
    )
    key = None
    try:
        key = winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            reg_path,
            0,
            winreg.KEY_SET_VALUE,
        )
        winreg.SetValueEx(key, "MSISupported", 0, winreg.REG_DWORD, 1 if enabled else 0)
    except PermissionError as exc:
        return (False, f"Administrator privileges required: {exc}")
    except OSError as exc:
        return (False, str(exc))
    finally:
        if key is not None:
            try:
                winreg.CloseKey(key)
            except OSError:
                logger.debug("set_pci_msi_mode: OSError ignored", exc_info=True)

    state_str = "enabled" if enabled else "disabled"
    return (
        True,
        f"MSI-Mode {state_str} for {cleaned}. Reboot required for the driver to apply the new interrupt mode.",
    )


def reset_bcd_timer_flags() -> Tuple[bool, str]:
    """Delete forced BCD timer overrides (`useplatformclock`, `disabledynamictick`).

    Treats 'element not found' / 'not found' as already clean rather than an error.
    Requires Administrator privileges.
    """
    if os.name != "nt":
        return (False, "BCD timer reset is only supported on Windows.")

    bcdedit_path = _get_system_exe("bcdedit.exe")
    flags = ("useplatformclock", "disabledynamictick")
    removed: List[str] = []

    for flag in flags:
        try:
            proc = subprocess.run(
                [bcdedit_path, "/deletevalue", flag],
                capture_output=True,
                text=True,
                timeout=15,
                creationflags=0x08000000,
            )
        except Exception as exc:
            logger.warning("Could not execute bcdedit.exe /deletevalue %s: %s", flag, exc)
            return (False, f"Failed to run bcdedit.exe: {exc}")

        combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).lower()
        if "access is denied" in combined:
            return (False, "Administrator privileges required to modify BCD.")

        if proc.returncode == 0:
            removed.append(flag)
        elif "not found" in combined or "element not found" in combined:
            continue
        else:
            err_msg = (proc.stderr or proc.stdout or "").strip() or f"bcdedit exited with code {proc.returncode}"
            return (False, f"Failed to reset {flag}: {err_msg}")

    if removed:
        return (
            True,
            f"Removed BCD timer flag(s): {', '.join(removed)}. "
            "Reboot required for Windows to apply default platform timer settings.",
        )

    return (
        True,
        "BCD timer flags (useplatformclock, disabledynamictick) are already at Windows defaults (no reboot required).",
    )


class _VSFixedFileInfo(ctypes.Structure):
    _fields_ = [
        ("dwSignature", ctypes.wintypes.DWORD),
        ("dwStrucVersion", ctypes.wintypes.DWORD),
        ("dwFileVersionMS", ctypes.wintypes.DWORD),
        ("dwFileVersionLS", ctypes.wintypes.DWORD),
        ("dwProductVersionMS", ctypes.wintypes.DWORD),
        ("dwProductVersionLS", ctypes.wintypes.DWORD),
        ("dwFileFlagsMask", ctypes.wintypes.DWORD),
        ("dwFileFlags", ctypes.wintypes.DWORD),
        ("dwFileOS", ctypes.wintypes.DWORD),
        ("dwFileType", ctypes.wintypes.DWORD),
        ("dwFileSubtype", ctypes.wintypes.DWORD),
        ("dwFileDateMS", ctypes.wintypes.DWORD),
        ("dwFileDateLS", ctypes.wintypes.DWORD),
    ]


def _resolve_driver_image_path(image_path: str) -> str:
    """Resolve a Windows service ImagePath value to a local filesystem path."""
    raw = image_path.strip()
    if not raw:
        return ""
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        raw = raw[1:-1].strip()
    elif raw.startswith('"'):
        end_quote = raw.find('"', 1)
        if end_quote != -1:
            raw = raw[1:end_quote].strip()

    raw = os.path.expandvars(raw)

    low = raw.lower()
    if low.startswith("\\??\\") or low.startswith("\\\\?\\"):
        raw = raw[4:]
    elif low.startswith("\\systemroot\\"):
        raw = os.path.join(system_root(), raw[len("\\systemroot\\"):])
    elif low.startswith("system32\\") or low.startswith("syswow64\\"):
        raw = os.path.join(system_root(), raw)

    return os.path.normpath(raw)


def _get_file_version(file_path: str) -> str:
    """Read PE file version (a.b.c.d) via version.dll VS_FIXEDFILEINFO, returning '' on error."""
    if os.name != "nt" or not file_path:
        return ""
    try:
        version_dll = ctypes.WinDLL("version", use_last_error=True)

        get_size = version_dll.GetFileVersionInfoSizeW
        get_size.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.wintypes.DWORD)]
        get_size.restype = ctypes.wintypes.DWORD

        get_info = version_dll.GetFileVersionInfoW
        get_info.argtypes = [
            ctypes.c_wchar_p,
            ctypes.wintypes.DWORD,
            ctypes.wintypes.DWORD,
            ctypes.c_void_p,
        ]
        get_info.restype = ctypes.wintypes.BOOL

        ver_query = version_dll.VerQueryValueW
        ver_query.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.wintypes.UINT),
        ]
        ver_query.restype = ctypes.wintypes.BOOL

        handle = ctypes.wintypes.DWORD(0)
        size = get_size(file_path, ctypes.byref(handle))
        if not size:
            return ""

        buf = ctypes.create_string_buffer(size)
        if not get_info(file_path, 0, size, buf):
            return ""

        lp_buf = ctypes.c_void_p()
        u_len = ctypes.wintypes.UINT(0)
        if not ver_query(buf, "\\", ctypes.byref(lp_buf), ctypes.byref(u_len)):
            return ""
        if not lp_buf.value or u_len.value < ctypes.sizeof(_VSFixedFileInfo):
            return ""

        fixed = ctypes.cast(lp_buf, ctypes.POINTER(_VSFixedFileInfo)).contents
        if fixed.dwSignature != 0xFEEF04BD:
            return ""

        major = (fixed.dwFileVersionMS >> 16) & 0xFFFF
        minor = fixed.dwFileVersionMS & 0xFFFF
        build = (fixed.dwFileVersionLS >> 16) & 0xFFFF
        revision = fixed.dwFileVersionLS & 0xFFFF
        return f"{major}.{minor}.{build}.{revision}"
    except Exception:
        logger.debug("_get_file_version: falling back after an error", exc_info=True)
        return ""


def audit_latency_sensitive_drivers() -> List[LatencyDriverInfo]:
    """Audit known DPC/latency-sensitive kernel driver services via native winreg.

    Inspects HKLM\\SYSTEM\\CurrentControlSet\\Services\\<name> for active
    (Start != 4) services whose ImagePath resolves to an existing .sys file.
    Zero PowerShell, 100% SAC-safe.
    """
    if os.name != "nt" or winreg is None:
        return []

    results: List[LatencyDriverInfo] = []
    services_root = r"SYSTEM\CurrentControlSet\Services"

    for category, service_names in _LATENCY_DRIVER_SERVICES:
        for svc_name in service_names:
            reg_path = f"{services_root}\\{svc_name}"
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path, 0, winreg.KEY_READ)
            except OSError:
                logger.debug("audit_latency_sensitive_drivers: OSError ignored", exc_info=True)
                continue

            try:
                start_val = _query_reg_value(key, "Start")
                if start_val == 4:
                    continue

                raw_image_path = _query_reg_value(key, "ImagePath")
                if not isinstance(raw_image_path, str) or not raw_image_path.strip():
                    continue
            finally:
                winreg.CloseKey(key)

            resolved = _resolve_driver_image_path(raw_image_path)
            if not resolved or not resolved.lower().endswith(".sys") or not os.path.isfile(resolved):
                continue

            try:
                mtime = os.path.getmtime(resolved)
                modified_date = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
            except OSError:
                modified_date = ""

            version = _get_file_version(resolved)
            results.append(
                LatencyDriverInfo(
                    service_name=svc_name,
                    category=category,
                    file_name=os.path.basename(resolved),
                    version=version,
                    modified_date=modified_date,
                    image_path=resolved,
                )
            )

    results.sort(key=lambda d: (d.category, d.service_name))
    return results


def diagnose_latency_health() -> LatencyHealthReport:
    """Collect instant snapshot of timers and interrupt distribution."""
    timer = get_timer_resolution()
    clock = get_qpc_clock_info()
    interrupts = get_system_interrupt_stats()

    parts = [f"Timer: {timer.current_resolution_ms:.3f} ms", f"Clock: {clock.clock_source}"]
    if interrupts.imbalanced_core is not None:
        parts.append(interrupts.distribution_note)

    summary = " | ".join(parts)
    return LatencyHealthReport(
        timer=timer,
        clock=clock,
        interrupts=interrupts,
        summary=summary,
    )

