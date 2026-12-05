"""Pure-ctypes Windows Core Audio (MMDevice / IAudioEndpointVolume) engine.

Zero PyQt6 imports and zero pywin32/pythoncom dependencies (Smart App Control safe).
Uses only in-box Microsoft-signed ole32.dll COM vtables.
"""
from __future__ import annotations

import ctypes
from ctypes import POINTER, Structure, byref, c_float, c_int, c_uint, c_ulong, c_ushort, c_void_p, c_wchar_p
from dataclasses import dataclass
from typing import Callable, Iterable, Optional
import logging

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# COM / Core Audio Constants & GUIDs
# ---------------------------------------------------------------------------
CLSCTX_INPROC_SERVER = 0x1
COINIT_APARTMENTTHREADED = 0x2
E_RENDER = 0
E_CONSOLE = 0
DEVICE_STATE_ACTIVE = 0x00000001
STGM_READ = 0
VT_LPWSTR = 31


class GUID(Structure):
    _fields_ = [
        ("Data1", c_ulong),
        ("Data2", c_ushort),
        ("Data3", c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_str(cls, text: str) -> "GUID":
        cleaned = text.strip("{}").replace("-", "")
        d1 = int(cleaned[0:8], 16)
        d2 = int(cleaned[8:12], 16)
        d3 = int(cleaned[12:16], 16)
        d4 = (ctypes.c_ubyte * 8)(*[int(cleaned[16 + i * 2 : 18 + i * 2], 16) for i in range(8)])
        return cls(d1, d2, d3, d4)


class PROPERTYKEY(Structure):
    _fields_ = [("fmtid", GUID), ("pid", c_ulong)]


class PROPVARIANT(Structure):
    # Minimal 24-byte (x64) / 16-byte (x86) layout sufficient for VT_LPWSTR
    _fields_ = [
        ("vt", c_ushort),
        ("wReserved1", c_ushort),
        ("wReserved2", c_ushort),
        ("wReserved3", c_ushort),
        ("pwszVal", c_wchar_p),
        ("_pad", c_void_p),
    ]


CLSID_MMDeviceEnumerator = GUID.from_str("{BCDE0395-E52F-467C-8E3D-C4579291692E}")
IID_IMMDeviceEnumerator = GUID.from_str("{A95664D2-9614-4F35-A746-DE8DB63617E6}")
IID_IAudioEndpointVolume = GUID.from_str("{5CDF2C82-841E-4546-9722-0CF74078229A}")
CLSID_CPolicyConfigClient = GUID.from_str("{870AF99C-171D-4F9E-AF0D-E63DF40C2BC9}")
IID_IPolicyConfig = GUID.from_str("{F8679F50-850A-41CF-9C72-430F290290C8}")
PKEY_Device_FriendlyName = PROPERTYKEY(
    GUID.from_str("{A45C254E-DF1C-4EFD-8020-67D146A850E0}"), 14
)

_ole32 = ctypes.windll.ole32
_ole32.CoInitializeEx.argtypes = [c_void_p, c_ulong]
_ole32.CoInitializeEx.restype = c_int
_ole32.CoUninitialize.argtypes = []
_ole32.CoUninitialize.restype = None
_ole32.CoCreateInstance.argtypes = [POINTER(GUID), c_void_p, c_ulong, POINTER(GUID), POINTER(c_void_p)]
_ole32.CoCreateInstance.restype = c_int
_ole32.CoTaskMemFree.argtypes = [c_void_p]
_ole32.CoTaskMemFree.restype = None
_ole32.PropVariantClear.argtypes = [POINTER(PROPVARIANT)]
_ole32.PropVariantClear.restype = c_int


def _vtbl_call(ptr: c_void_p, index: int, restype, argtypes: list, *args):
    """Invoke COM method at `index` in the object's vtable."""
    vtable = ctypes.cast(ptr, POINTER(POINTER(c_void_p))).contents
    fn_type = ctypes.WINFUNCTYPE(restype, c_void_p, *argtypes)
    fn = fn_type(vtable[index])
    return fn(ptr, *args)


def _com_release(ptr: Optional[c_void_p]) -> None:
    if ptr and ptr.value:
        try:
            _vtbl_call(ptr, 2, c_ulong, [])
        except Exception:
            logger.warning("_com_release: _vtbl_call() failed", exc_info=True)


class _ComApartment:
    """Context manager ensuring COM is initialized on the calling thread."""

    def __init__(self) -> None:
        self._should_uninit = False

    def __enter__(self):
        hr = _ole32.CoInitializeEx(None, COINIT_APARTMENTTHREADED)
        # S_OK (0) or S_FALSE (1) -> balanced with CoUninitialize; RPC_E_CHANGED_MODE (0x80010106) -> already init
        self._should_uninit = hr in (0, 1)
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        if self._should_uninit:
            _ole32.CoUninitialize()


# ---------------------------------------------------------------------------
# Public Data Model
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class AudioOutput:
    device_id: str
    name: str
    volume_pct: int  # 0..100
    muted: bool
    is_default: bool = False


def _get_device_id(dev_ptr: c_void_p) -> str:
    raw_id = c_wchar_p()
    hr = _vtbl_call(dev_ptr, 5, c_int, [POINTER(c_wchar_p)], byref(raw_id))
    if hr < 0 or not raw_id.value:
        return ""
    try:
        return str(raw_id.value)
    finally:
        _ole32.CoTaskMemFree(ctypes.cast(raw_id, c_void_p))


def _get_device_friendly_name(dev_ptr: c_void_p) -> str:
    props = c_void_p()
    hr = _vtbl_call(dev_ptr, 4, c_int, [c_ulong, POINTER(c_void_p)], STGM_READ, byref(props))
    if hr < 0 or not props.value:
        return "Audio Output"
    pv = PROPVARIANT()
    try:
        hr2 = _vtbl_call(
            props, 5, c_int, [POINTER(PROPERTYKEY), POINTER(PROPVARIANT)],
            byref(PKEY_Device_FriendlyName), byref(pv),
        )
        if hr2 >= 0 and pv.vt == VT_LPWSTR and pv.pwszVal:
            return str(pv.pwszVal)
        return "Audio Output"
    finally:
        _ole32.PropVariantClear(byref(pv))
        _com_release(props)


def _activate_volume(dev_ptr: c_void_p) -> Optional[c_void_p]:
    vol = c_void_p()
    hr = _vtbl_call(
        dev_ptr, 3, c_int,
        [POINTER(GUID), c_ulong, c_void_p, POINTER(c_void_p)],
        byref(IID_IAudioEndpointVolume), CLSCTX_INPROC_SERVER, None, byref(vol),
    )
    if hr < 0 or not vol.value:
        return None
    return vol


def _get_volume_scalar(vol_ptr: c_void_p) -> float:
    level = c_float(0.0)
    hr = _vtbl_call(vol_ptr, 9, c_int, [POINTER(c_float)], byref(level))
    if hr < 0:
        raise OSError(f"GetMasterVolumeLevelScalar failed (HR=0x{hr & 0xFFFFFFFF:08X})")
    return float(level.value)


def _set_volume_scalar(vol_ptr: c_void_p, level: float) -> None:
    clamped = max(0.0, min(1.0, float(level)))
    hr = _vtbl_call(vol_ptr, 7, c_int, [c_float, c_void_p], c_float(clamped), None)
    if hr < 0:
        raise OSError(f"SetMasterVolumeLevelScalar failed (HR=0x{hr & 0xFFFFFFFF:08X})")


def _get_mute(vol_ptr: c_void_p) -> bool:
    muted = c_int(0)
    hr = _vtbl_call(vol_ptr, 15, c_int, [POINTER(c_int)], byref(muted))
    if hr < 0:
        raise OSError(f"GetMute failed (HR=0x{hr & 0xFFFFFFFF:08X})")
    return bool(muted.value)


def _set_mute(vol_ptr: c_void_p, muted: bool) -> None:
    hr = _vtbl_call(vol_ptr, 14, c_int, [c_int, c_void_p], 1 if muted else 0, None)
    if hr < 0:
        raise OSError(f"SetMute failed (HR=0x{hr & 0xFFFFFFFF:08X})")


def _visit_active_outputs(visitor: Callable[[str, c_void_p, c_void_p, str], None]) -> tuple[int, int]:
    """Enumerate all active render endpoints and invoke `visitor(dev_id, dev_ptr, vol_ptr, default_id)`."""
    visited = 0
    failures = 0
    with _ComApartment():
        enum_ptr = c_void_p()
        hr = _ole32.CoCreateInstance(
            byref(CLSID_MMDeviceEnumerator),
            None,
            CLSCTX_INPROC_SERVER,
            byref(IID_IMMDeviceEnumerator),
            byref(enum_ptr),
        )
        if hr < 0 or not enum_ptr.value:
            raise OSError(f"Could not create MMDeviceEnumerator (HR=0x{hr & 0xFFFFFFFF:08X})")

        coll_ptr = c_void_p()
        default_id = ""
        try:
            def_dev = c_void_p()
            if _vtbl_call(enum_ptr, 4, c_int, [c_int, c_int, POINTER(c_void_p)], E_RENDER, E_CONSOLE, byref(def_dev)) >= 0 and def_dev.value:
                try:
                    default_id = _get_device_id(def_dev)
                finally:
                    _com_release(def_dev)

            hr2 = _vtbl_call(
                enum_ptr, 3, c_int, [c_int, c_ulong, POINTER(c_void_p)],
                E_RENDER, DEVICE_STATE_ACTIVE, byref(coll_ptr),
            )
            if hr2 < 0 or not coll_ptr.value:
                raise OSError(f"EnumAudioEndpoints failed (HR=0x{hr2 & 0xFFFFFFFF:08X})")

            count = c_uint(0)
            if _vtbl_call(coll_ptr, 3, c_int, [POINTER(c_uint)], byref(count)) < 0:
                return 0, 1

            for idx in range(count.value):
                dev_ptr = c_void_p()
                vol_ptr: Optional[c_void_p] = None
                try:
                    if _vtbl_call(coll_ptr, 4, c_int, [c_uint, POINTER(c_void_p)], idx, byref(dev_ptr)) < 0 or not dev_ptr.value:
                        failures += 1
                        continue
                    dev_id = _get_device_id(dev_ptr)
                    vol_ptr = _activate_volume(dev_ptr)
                    if vol_ptr is None:
                        failures += 1
                        continue
                    visitor(dev_id, dev_ptr, vol_ptr, default_id)
                    visited += 1
                except Exception:
                    logger.warning("_visit_active_outputs: falling back after an error", exc_info=True)
                    failures += 1
                finally:
                    _com_release(vol_ptr)
                    _com_release(dev_ptr)
        finally:
            _com_release(coll_ptr)
            _com_release(enum_ptr)
    return visited, failures


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def list_audio_outputs() -> list[AudioOutput]:
    """Return all currently connected & active Windows audio render endpoints."""
    outputs: list[AudioOutput] = []

    def _collect(dev_id: str, dev_ptr: c_void_p, vol_ptr: c_void_p, default_id: str) -> None:
        name = _get_device_friendly_name(dev_ptr)
        vol = round(_get_volume_scalar(vol_ptr) * 100.0)
        muted = _get_mute(vol_ptr)
        outputs.append(
            AudioOutput(
                device_id=dev_id,
                name=name,
                volume_pct=max(0, min(100, int(vol))),
                muted=muted,
                is_default=(dev_id == default_id),
            )
        )

    _visit_active_outputs(_collect)
    outputs.sort(key=lambda o: (0 if o.is_default else 1, o.name.lower()))
    return outputs


def step_all_outputs(
    delta_scalar: float,
    excluded_ids: Optional[Iterable[str]] = None,
    multipliers: Optional[dict[str, float]] = None,
    max_caps: Optional[dict[str, int]] = None,
) -> tuple[int, int]:
    """Adjust all active non-excluded audio outputs by `delta_scalar` (e.g. +0.02 or -0.02).

    Honors per-device step `multipliers` (default 1.0) and `max_caps` (10..100%, default 100%).
    Returns `(adjusted_count, failed_count)`.
    """
    excluded = set(excluded_ids or ())
    mult_map = multipliers or {}
    cap_map = max_caps or {}
    adjusted = 0

    def _step(dev_id: str, _dev_ptr: c_void_p, vol_ptr: c_void_p, _default_id: str) -> None:
        nonlocal adjusted
        if dev_id in excluded:
            return
        cur = _get_volume_scalar(vol_ptr)
        mult = max(0.25, min(3.0, float(mult_map.get(dev_id, 1.0))))
        cap = max(0.10, min(1.0, float(cap_map.get(dev_id, 100)) / 100.0))
        nxt = max(0.0, min(cap, cur + delta_scalar * mult))
        if abs(nxt - cur) > 0.0001:
            _set_volume_scalar(vol_ptr, nxt)
        adjusted += 1

    _visited, failures = _visit_active_outputs(_step)
    return adjusted, failures


def set_default_audio_output(device_id: str) -> bool:
    """Set the given MMDevice ID as the default Windows playback device for Console, Multimedia, and Comms."""
    if not device_id:
        return False
    with _ComApartment():
        cfg_ptr = c_void_p()
        hr = _ole32.CoCreateInstance(
            byref(CLSID_CPolicyConfigClient),
            None,
            CLSCTX_INPROC_SERVER,
            byref(IID_IPolicyConfig),
            byref(cfg_ptr),
        )
        if hr < 0 or not cfg_ptr.value:
            return False
        try:
            ok = True
            for role in (0, 1, 2):  # eConsole, eMultimedia, eCommunications
                hr_set = _vtbl_call(cfg_ptr, 13, c_int, [c_wchar_p, c_int], device_id, role)
                if hr_set < 0:
                    ok = False
            return ok
        finally:
            _com_release(cfg_ptr)


def apply_audio_profile(volumes: dict[str, int], mutes: dict[str, bool]) -> tuple[int, int]:
    """Restore per-device volume percentages and mute states from a saved audio profile."""
    applied = 0

    def _apply(dev_id: str, _dev_ptr: c_void_p, vol_ptr: c_void_p, _default_id: str) -> None:
        nonlocal applied
        changed = False
        if dev_id in volumes:
            _set_volume_scalar(vol_ptr, max(0.0, min(1.0, float(volumes[dev_id]) / 100.0)))
            changed = True
        if dev_id in mutes:
            _set_mute(vol_ptr, bool(mutes[dev_id]))
            changed = True
        if changed:
            applied += 1

    _visited, failures = _visit_active_outputs(_apply)
    return applied, failures


def sync_all_outputs(level_scalar: float, excluded_ids: Optional[Iterable[str]] = None) -> tuple[int, int]:
    """Set all active non-excluded audio outputs to the same target scalar level (`0.0..1.0`)."""
    excluded = set(excluded_ids or ())
    target = max(0.0, min(1.0, float(level_scalar)))
    adjusted = 0

    def _sync(dev_id: str, _dev_ptr: c_void_p, vol_ptr: c_void_p, _default_id: str) -> None:
        nonlocal adjusted
        if dev_id in excluded:
            return
        _set_volume_scalar(vol_ptr, target)
        adjusted += 1

    _visited, failures = _visit_active_outputs(_sync)
    return adjusted, failures


def toggle_mute_all(excluded_ids: Optional[Iterable[str]] = None) -> tuple[bool, int, int]:
    """Toggle mute across all active non-excluded outputs (mutes all if any is unmuted, else unmutes all)."""
    excluded = set(excluded_ids or ())
    outputs = [o for o in list_audio_outputs() if o.device_id not in excluded]
    if not outputs:
        return False, 0, 0
    target_mute = any(not o.muted for o in outputs)
    adjusted = 0

    def _apply(dev_id: str, _dev_ptr: c_void_p, vol_ptr: c_void_p, _default_id: str) -> None:
        nonlocal adjusted
        if dev_id in excluded:
            return
        _set_mute(vol_ptr, target_mute)
        adjusted += 1

    _visited, failures = _visit_active_outputs(_apply)
    return target_mute, adjusted, failures


def set_output_volume(device_id: str, level_scalar: float) -> bool:
    """Set volume (0.0..1.0) for a single output device by its MMDevice ID."""
    found = False

    def _set(dev_id: str, _dev_ptr: c_void_p, vol_ptr: c_void_p, _default_id: str) -> None:
        nonlocal found
        if dev_id == device_id:
            _set_volume_scalar(vol_ptr, level_scalar)
            found = True

    _visit_active_outputs(_set)
    return found


def set_output_mute(device_id: str, muted: bool) -> bool:
    """Set mute state for a single output device by its MMDevice ID."""
    found = False

    def _set(dev_id: str, _dev_ptr: c_void_p, vol_ptr: c_void_p, _default_id: str) -> None:
        nonlocal found
        if dev_id == device_id:
            _set_mute(vol_ptr, muted)
            found = True

    _visit_active_outputs(_set)
    return found
