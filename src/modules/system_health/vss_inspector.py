"""Volume Shadow Copy (VSS) Writers & Providers Health Inspector.

Parses VSS writers and providers, flags stalled or failed writers, and provides
safe service restart remediation for failed backups and restore points.
Pure Python (Qt-free), robust and SAC-safe.
"""
from __future__ import annotations

import logging
import re
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class VssWriter:
    name: str
    id_guid: str
    instance_id: str
    state_code: int
    state_desc: str
    last_error: str
    is_failed: bool = False

    @property
    def is_stable(self) -> bool:
        return self.state_code == 1 and ("no error" in self.last_error.lower() or not self.last_error)


def parse_vssadmin_writers(output: str) -> List[VssWriter]:
    """Parse output of `vssadmin list writers`."""
    writers: List[VssWriter] = []
    current: Dict[str, str] = {}

    def flush():
        name = current.get("writer name", "")
        if name:
            # State line format: [1] Stable, [5] Waiting for completion, [8] Failed
            state_raw = current.get("state", "")
            code_m = re.search(r"\[(\d+)\]", state_raw)
            state_code = int(code_m.group(1)) if code_m else 0
            state_desc = re.sub(r"\[\d+\]\s*", "", state_raw).strip()
            last_err = current.get("last error", "").strip()

            is_failed = state_code not in (1, 5) or ("no error" not in last_err.lower() and bool(last_err))

            writers.append(VssWriter(
                name=name.strip("'\""),
                id_guid=current.get("writer id", "").strip("{}"),
                instance_id=current.get("writer instance id", "").strip("{}"),
                state_code=state_code,
                state_desc=state_desc,
                last_error=last_err,
                is_failed=is_failed,
            ))

    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            k_clean = k.strip().lower()
            v_clean = v.strip()
            if k_clean == "writer name":
                if current:
                    flush()
                    current = {}
            current[k_clean] = v_clean

    if current:
        flush()

    return writers


@dataclass
class ShadowStorageEntry:
    volume: str
    storage_volume: str = ""
    used: str = ""
    allocated: str = ""
    maximum: str = ""
    percent_used: Optional[float] = None


_SIZE_RE = re.compile(r"([\d.,]+)\s*(bytes?|b|kb|mb|gb|tb|pb)", re.IGNORECASE)
_PCT_RE = re.compile(r"\((\d+(?:\.\d+)?)\s*%\)")
_DRIVE_PAREN_RE = re.compile(r"\(([A-Za-z]:)\)")

_UNIT_MULTIPLIERS = {
    "b": 1.0,
    "byte": 1.0,
    "bytes": 1.0,
    "kb": 1024.0,
    "mb": 1024.0 ** 2,
    "gb": 1024.0 ** 3,
    "tb": 1024.0 ** 4,
    "pb": 1024.0 ** 5,
}


def _parse_size_bytes(text: str) -> Optional[float]:
    m = _SIZE_RE.search(text or "")
    if not m:
        return None
    try:
        val = float(m.group(1).replace(",", ""))
    except ValueError:
        return None
    unit = m.group(2).lower()
    return val * _UNIT_MULTIPLIERS.get(unit, 1.0)


def _extract_volume_label(raw: str) -> str:
    m = _DRIVE_PAREN_RE.search(raw or "")
    if m:
        return m.group(1).upper()
    return (raw or "").strip()


def parse_vssadmin_shadowstorage(output: str) -> List[ShadowStorageEntry]:
    """Parse output of `vssadmin list shadowstorage`."""
    entries: List[ShadowStorageEntry] = []
    current: Dict[str, str] = {}

    def flush() -> None:
        raw_vol = current.get("for volume", "")
        if not raw_vol:
            return
        used_raw = current.get("used shadow copy storage space", "")
        alloc_raw = current.get("allocated shadow copy storage space", "")
        max_raw = current.get("maximum shadow copy storage space", "")

        used_bytes = _parse_size_bytes(used_raw)
        max_bytes = _parse_size_bytes(max_raw)
        pct: Optional[float] = None
        if used_bytes is not None and max_bytes is not None and max_bytes > 0:
            pct = round((used_bytes / max_bytes) * 100.0, 1)
        else:
            m_pct = _PCT_RE.search(used_raw)
            if m_pct:
                try:
                    pct = float(m_pct.group(1))
                except ValueError:
                    pct = None

        entries.append(ShadowStorageEntry(
            volume=_extract_volume_label(raw_vol),
            storage_volume=_extract_volume_label(current.get("shadow copy storage volume", "")),
            used=used_raw.strip(),
            allocated=alloc_raw.strip(),
            maximum=max_raw.strip(),
            percent_used=pct,
        ))

    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.lower().startswith("shadow copy storage association"):
            if current:
                flush()
                current = {}
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            k_clean = k.strip().lower()
            v_clean = v.strip()
            if k_clean == "for volume" and current:
                flush()
                current = {}
            current[k_clean] = v_clean

    if current:
        flush()

    return entries


def query_shadow_storage() -> Tuple[List[ShadowStorageEntry], str]:
    """Execute `vssadmin list shadowstorage` and parse storage allocations.

    Returns (entries, error_reason). On unelevated refusal or failure,
    error_reason is always a non-empty explanation (never silently empty).
    """
    try:
        proc = subprocess.run(
            ["vssadmin.exe", "list", "shadowstorage"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = proc.stdout or ""
        err = proc.stderr or ""
        if proc.returncode != 0:
            detail = (err or out or f"exit code {proc.returncode}").strip()
            return [], f"vssadmin refused ({proc.returncode}): {detail}"
        entries = parse_vssadmin_shadowstorage(out)
        if not entries:
            low = (out + "\n" + err).lower()
            if "error:" in low or "permissions" in low or "elevated" in low or "access is denied" in low:
                return [], (err or out).strip()
        return entries, ""
    except Exception as exc:
        return [], f"Failed to run vssadmin list shadowstorage: {exc}"


def get_vss_writers_status() -> Tuple[List[VssWriter], str]:
    """Execute vssadmin list writers and parse output."""
    try:
        proc = subprocess.run(
            ["vssadmin.exe", "list", "writers"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            return [], f"vssadmin refused ({proc.returncode}): {err}"
        return parse_vssadmin_writers(proc.stdout), ""
    except Exception as exc:
        return [], f"Failed to run vssadmin: {exc}"


def restart_vss_services() -> Tuple[bool, str]:
    """Restart VSS, swprv, and CryptSvc to reset stalled VSS writers."""
    services = ["vss", "swprv", "cryptsvc"]
    log = []

    # 1. Stop services
    for svc in services:
        try:
            subprocess.run(
                ["net.exe", "stop", svc, "/y"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            log.append(f"Stopped {svc}")
        except Exception as e:
            log.append(f"Failed to stop {svc}: {e}")

    # 2. Start services
    success = True
    for svc in reversed(services):
        try:
            res = subprocess.run(
                ["net.exe", "start", svc],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res.returncode == 0:
                log.append(f"Started {svc}")
            else:
                success = False
                err_text = (res.stderr or res.stdout or "").strip()
                log.append(f"Failed to start {svc}: {err_text}")
        except Exception as e:
            success = False
            log.append(f"Error starting {svc}: {e}")

    return success, "\n".join(log)
