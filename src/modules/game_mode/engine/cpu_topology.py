"""Native Windows CPU L3-cache CCD & hybrid P/E-core topology (Qt-free).

Uses Microsoft-signed kernel32.GetLogicalProcessorInformationEx (RelationCache
and RelationProcessorCore) — zero pywin32, zero WMI, 100% SAC-safe.

Measured 2026-12-02 on AMD Ryzen 9 9950X3D (32 logical threads):
- L3 Domain 0 (V-Cache CCD0): 96 MiB, group 0, mask 0x0000FFFF (16 threads)
- L3 Domain 1 (Freq CCD1):    32 MiB, group 0, mask 0xFFFF0000 (16 threads)
"""
from __future__ import annotations

import ctypes
import logging
import struct
from ctypes import wintypes
from dataclasses import dataclass, field
from functools import lru_cache
from typing import List, Optional

logger = logging.getLogger(__name__)

_RELATION_PROCESSOR_CORE = 0
_RELATION_CACHE = 2


class _GROUP_AFFINITY(ctypes.Structure):
    _fields_ = [
        ("Mask", ctypes.c_size_t),
        ("Group", wintypes.WORD),
        ("Reserved", wintypes.WORD * 3),
    ]


class _CACHE_RELATIONSHIP(ctypes.Structure):
    _fields_ = [
        ("Level", ctypes.c_ubyte),
        ("Associativity", ctypes.c_ubyte),
        ("LineSize", wintypes.WORD),
        ("CacheSize", wintypes.DWORD),
        ("Type", ctypes.c_int),
        ("Reserved", ctypes.c_ubyte * 18),
        ("GroupCount", wintypes.WORD),
        ("GroupMask", _GROUP_AFFINITY),
    ]


class _PROCESSOR_RELATIONSHIP(ctypes.Structure):
    _fields_ = [
        ("Flags", ctypes.c_ubyte),
        ("EfficiencyClass", ctypes.c_ubyte),
        ("Reserved", ctypes.c_ubyte * 20),
        ("GroupCount", wintypes.WORD),
        ("GroupMask", _GROUP_AFFINITY),
    ]


@dataclass(frozen=True)
class L3Domain:
    cache_bytes: int
    group: int
    mask: int
    threads: int

    @property
    def cache_mib(self) -> int:
        return self.cache_bytes // (1024 * 1024)


@dataclass(frozen=True)
class CpuTopology:
    l3_domains: List[L3Domain] = field(default_factory=list)
    pcore_mask: Optional[int] = None
    ecore_mask: Optional[int] = None

    @property
    def has_asymmetric_l3(self) -> bool:
        sizes = {d.cache_bytes for d in self.l3_domains}
        return len(self.l3_domains) >= 2 and len(sizes) >= 2

    @property
    def vcache_mask(self) -> Optional[int]:
        """Mask of the L3 domain with the largest cache (e.g. X3D V-Cache CCD)."""
        group0 = [d for d in self.l3_domains if d.group == 0 and d.mask]
        if len(group0) < 2:
            return None
        best = max(group0, key=lambda d: d.cache_bytes)
        return best.mask

    @property
    def non_vcache_mask(self) -> Optional[int]:
        """Combined mask of non-V-Cache L3 domains in processor group 0."""
        group0 = [d for d in self.l3_domains if d.group == 0 and d.mask]
        if len(group0) < 2:
            return None
        best = max(group0, key=lambda d: d.cache_bytes)
        other = 0
        for d in group0:
            if d is not best:
                other |= d.mask
        return other or None

    @property
    def is_hybrid(self) -> bool:
        return bool(self.pcore_mask and self.ecore_mask)


def _query_raw(relation: int) -> Optional[bytes]:
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetLogicalProcessorInformationEx.argtypes = [
            ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetLogicalProcessorInformationEx.restype = wintypes.BOOL
        needed = wintypes.DWORD(0)
        kernel32.GetLogicalProcessorInformationEx(relation, None, ctypes.byref(needed))
        if not needed.value:
            return None
        buf = ctypes.create_string_buffer(needed.value)
        if not kernel32.GetLogicalProcessorInformationEx(relation, buf, ctypes.byref(needed)):
            return None
        return buf.raw[:needed.value]
    except Exception as exc:
        logger.debug("cpu_topology: GetLogicalProcessorInformationEx(%d) failed: %s", relation, exc)
        return None


def _parse_l3(raw: Optional[bytes]) -> List[L3Domain]:
    if not raw:
        return []
    domains: List[L3Domain] = []
    off = 0
    total = len(raw)
    min_entry = 8 + ctypes.sizeof(_CACHE_RELATIONSHIP)
    while off + 8 <= total:
        rel, size = struct.unpack_from("<II", raw, off)
        if size <= 0 or off + size > total:
            break
        if rel == _RELATION_CACHE and size >= min_entry:
            c = _CACHE_RELATIONSHIP.from_buffer_copy(raw, off + 8)
            if c.Level == 3 and c.GroupMask.Mask:
                m = int(c.GroupMask.Mask)
                domains.append(L3Domain(
                    cache_bytes=int(c.CacheSize),
                    group=int(c.GroupMask.Group),
                    mask=m,
                    threads=m.bit_count(),
                ))
        off += size
    domains.sort(key=lambda d: (d.group, d.mask))
    return domains


def _parse_hybrid(raw: Optional[bytes]):
    if not raw:
        return None, None
    by_class: dict[int, int] = {}
    off = 0
    total = len(raw)
    min_entry = 8 + ctypes.sizeof(_PROCESSOR_RELATIONSHIP)
    while off + 8 <= total:
        rel, size = struct.unpack_from("<II", raw, off)
        if size <= 0 or off + size > total:
            break
        if rel == _RELATION_PROCESSOR_CORE and size >= min_entry:
            p = _PROCESSOR_RELATIONSHIP.from_buffer_copy(raw, off + 8)
            if p.GroupMask.Group == 0 and p.GroupMask.Mask:
                cls = int(p.EfficiencyClass)
                by_class[cls] = by_class.get(cls, 0) | int(p.GroupMask.Mask)
        off += size
    if len(by_class) < 2:
        return None, None
    highest = max(by_class)
    p_mask = by_class[highest]
    e_mask = 0
    for cls, mask in by_class.items():
        if cls != highest:
            e_mask |= mask
    return (p_mask or None), (e_mask or None)


@lru_cache(maxsize=1)
def query_topology() -> CpuTopology:
    """Query hardware L3 CCD domains and hybrid P/E-core masks (cached)."""
    l3 = _parse_l3(_query_raw(_RELATION_CACHE))
    p_mask, e_mask = _parse_hybrid(_query_raw(_RELATION_PROCESSOR_CORE))
    return CpuTopology(l3_domains=l3, pcore_mask=p_mask, ecore_mask=e_mask)
