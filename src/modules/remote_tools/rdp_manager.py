"""Qt-free RDP profile, .rdp file, reachability, credential, and launcher engine.

Strictly standalone Windows 10/11 client / workgroup scope.
Uses only native Windows tools (mstsc, cmdkey, quickassist, msra), winreg, and socket.
"""
from __future__ import annotations

import json
import logging
import os
import re
import socket
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, List, Optional, Sequence, Tuple

from core.run import run

logger = logging.getLogger(__name__)

_MSTSC_DEFAULT_KEY = r"Software\Microsoft\Terminal Server Client\Default"
_MSTSC_SERVERS_KEY = r"Software\Microsoft\Terminal Server Client\Servers"


@dataclass
class RdpProfile:
    """Saved Remote Desktop connection profile."""

    name: str
    host: str
    port: int = 3389
    username: str = ""
    tag: str = ""
    fullscreen: bool = True
    multimon: bool = False
    width: int = 1920
    height: int = 1080
    admin_session: bool = False
    public_mode: bool = False
    clipboard: bool = True
    audio_mode: int = 0  # 0=local, 1=remote, 2=none
    redirect_drives: bool = False
    redirect_printers: bool = False
    redirect_smartcards: bool = False
    lan_gaming_preset: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RdpProfile":
        def _int(val: Any, default: int) -> int:
            try:
                return int(val)
            except (TypeError, ValueError):
                return default

        audio = _int(data.get("audio_mode", 0), 0)
        if audio not in (0, 1, 2):
            audio = 0

        port = _int(data.get("port", 3389), 3389)
        if not (1 <= port <= 65535):
            port = 3389

        width = max(640, _int(data.get("width", 1920), 1920))
        height = max(480, _int(data.get("height", 1080), 1080))

        return cls(
            name=str(data.get("name") or data.get("host") or "Unnamed"),
            host=str(data.get("host") or "").strip(),
            port=port,
            username=str(data.get("username") or ""),
            tag=str(data.get("tag") or ""),
            fullscreen=bool(data.get("fullscreen", True)),
            multimon=bool(data.get("multimon", False)),
            width=width,
            height=height,
            admin_session=bool(data.get("admin_session", False)),
            public_mode=bool(data.get("public_mode", False)),
            clipboard=bool(data.get("clipboard", True)),
            audio_mode=audio,
            redirect_drives=bool(data.get("redirect_drives", False)),
            redirect_printers=bool(data.get("redirect_printers", False)),
            redirect_smartcards=bool(data.get("redirect_smartcards", False)),
            lan_gaming_preset=bool(data.get("lan_gaming_preset", False)),
        )


def default_profiles_path() -> Path:
    """Return %APPDATA%/WindowsTweaker/rdp_profiles.json."""
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    return Path(base) / "WindowsTweaker" / "rdp_profiles.json"


def load_profiles(path: Optional[str | Path] = None) -> List[RdpProfile]:
    """Load saved RDP profiles from JSON. Returns an empty list if missing or invalid."""
    target = Path(path) if path is not None else default_profiles_path()
    if not target.exists():
        return []
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("Failed to load RDP profiles from %s: %s", target, exc)
        return []
    if not isinstance(raw, list):
        return []
    profiles: List[RdpProfile] = []
    for item in raw:
        if isinstance(item, dict):
            profiles.append(RdpProfile.from_dict(item))
    return profiles


def save_profiles(
    profiles: Sequence[RdpProfile],
    path: Optional[str | Path] = None,
) -> Path:
    """Persist RDP profiles to JSON and return the written path."""
    target = Path(path) if path is not None else default_profiles_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = [p.to_dict() for p in profiles]
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return target


def _format_full_address(host: str, port: int) -> str:
    clean_host = host.strip()
    if port == 3389 or not clean_host:
        return clean_host
    if ":" in clean_host and not clean_host.startswith("["):
        return f"[{clean_host}]:{port}"
    return f"{clean_host}:{port}"


def _parse_full_address(addr: str) -> Tuple[str, int]:
    text = addr.strip()
    if not text:
        return "", 3389
    # Bracketed IPv6 with optional port: [::1]:3390
    if text.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", text)
        if m:
            host = m.group(1)
            port = int(m.group(2)) if m.group(2) else 3389
            return host, port if 1 <= port <= 65535 else 3389
    # host:port (single colon)
    if text.count(":") == 1:
        host, port_s = text.rsplit(":", 1)
        if port_s.isdigit():
            port = int(port_s)
            if 1 <= port <= 65535:
                return host.strip(), port
    return text, 3389


def build_rdp_file(profile: RdpProfile) -> str:
    """Generate a standards-compliant Windows .rdp file string from a profile."""
    lines: List[str] = [
        f"full address:s:{_format_full_address(profile.host, profile.port)}",
        f"screen mode id:i:{2 if profile.fullscreen else 1}",
        f"use multimon:i:{1 if profile.multimon else 0}",
        f"desktopwidth:i:{int(profile.width)}",
        f"desktopheight:i:{int(profile.height)}",
        "session bpp:i:32",
        f"administrative session:i:{1 if profile.admin_session else 0}",
        f"redirectclipboard:i:{1 if profile.clipboard else 0}",
        f"audiomode:i:{int(profile.audio_mode)}",
        f"drivestoredirect:s:{'*' if profile.redirect_drives else ''}",
        f"redirectprinters:i:{1 if profile.redirect_printers else 0}",
        f"redirectsmartcards:i:{1 if profile.redirect_smartcards else 0}",
        "allow font smoothing:i:1",
        "authentication level:i:2",
        "negotiate security layer:i:1",
    ]
    if profile.username.strip():
        lines.insert(1, f"username:s:{profile.username.strip()}")

    if profile.lan_gaming_preset:
        lines.extend([
            "networkautodetect:i:0",
            "connection type:i:6",
            "compression:i:0",
            "disable wallpaper:i:0",
            "allow desktop composition:i:1",
            "bitmapcachepersistenable:i:1",
        ])
    else:
        lines.extend([
            "networkautodetect:i:1",
            "connection type:i:7",
            "compression:i:1",
        ])

    return "\r\n".join(lines) + "\r\n"


def parse_rdp_file(text: str, default_name: str = "") -> RdpProfile:
    """Parse a Windows .rdp file's text into an RdpProfile."""
    values: dict[str, Tuple[str, str]] = {}
    for raw_line in text.lstrip("\ufeff").splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        key, typ, val = parts[0].strip().lower(), parts[1].strip().lower(), parts[2].strip()
        values[key] = (typ, val)

    def _str(key: str, default: str = "") -> str:
        return values[key][1] if key in values else default

    def _int(key: str, default: int) -> int:
        if key not in values:
            return default
        try:
            return int(values[key][1])
        except ValueError:
            return default

    host, port = _parse_full_address(_str("full address"))
    if port == 3389 and "server port" in values:
        sp = _int("server port", 3389)
        if 1 <= sp <= 65535:
            port = sp

    screen_mode = _int("screen mode id", 2)
    multimon = _int("use multimon", 0) == 1
    width = max(640, _int("desktopwidth", 1920))
    height = max(480, _int("desktopheight", 1080))
    admin_session = _int("administrative session", 0) == 1
    clipboard = _int("redirectclipboard", 1) != 0
    audio_mode = _int("audiomode", 0)
    if audio_mode not in (0, 1, 2):
        audio_mode = 0
    redirect_drives = bool(_str("drivestoredirect").strip())
    redirect_printers = _int("redirectprinters", 0) == 1
    redirect_smartcards = _int("redirectsmartcards", 0) == 1

    lan_gaming = (
        _int("networkautodetect", 1) == 0
        and _int("connection type", 7) == 6
        and _int("compression", 1) == 0
    )

    name = default_name.strip() or host or "Imported RDP"
    return RdpProfile(
        name=name,
        host=host,
        port=port,
        username=_str("username"),
        fullscreen=(screen_mode == 2),
        multimon=multimon,
        width=width,
        height=height,
        admin_session=admin_session,
        public_mode=False,
        clipboard=clipboard,
        audio_mode=audio_mode,
        redirect_drives=redirect_drives,
        redirect_printers=redirect_printers,
        redirect_smartcards=redirect_smartcards,
        lan_gaming_preset=lan_gaming,
    )


def probe_tcp_port(
    host: str,
    port: int,
    timeout: float = 1.5,
) -> Tuple[bool, Optional[float], str]:
    """Test TCP reachability to host:port and return (reachable, rtt_ms, detail)."""
    clean_host = host.strip()
    if not clean_host:
        return False, None, "Host is empty"
    if not (1 <= int(port) <= 65535):
        return False, None, f"Invalid port: {port}"

    start = time.perf_counter()
    try:
        with socket.create_connection((clean_host, int(port)), timeout=timeout):
            rtt_ms = round((time.perf_counter() - start) * 1000.0, 1)
            return True, rtt_ms, f"Open ({rtt_ms:.1f} ms)"
    except socket.timeout:
        return False, None, f"Timed out after {timeout:.1f}s"
    except socket.gaierror as exc:
        return False, None, f"DNS resolution failed: {exc}"
    except ConnectionRefusedError:
        return False, None, "Connection refused"
    except OSError as exc:
        return False, None, str(exc)


def launch_rdp(profile: RdpProfile) -> Tuple[bool, str]:
    """Write a temporary .rdp file and launch mstsc.exe."""
    if not profile.host.strip():
        return False, "Host is required to launch RDP."
    try:
        rdp_text = build_rdp_file(profile)
        fd, tmp_path = tempfile.mkstemp(prefix="winclienttool_", suffix=".rdp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(rdp_text)
        except Exception:
            os.close(fd)
            raise

        argv = ["mstsc", tmp_path]
        if profile.admin_session:
            argv.append("/admin")
        if profile.public_mode:
            argv.append("/public")

        subprocess.Popen(argv)
        return True, f"Launched mstsc for {profile.host}:{profile.port}"
    except OSError as exc:
        logger.warning("Failed to launch mstsc: %s", exc)
        return False, f"Failed to launch mstsc: {exc}"


def launch_quick_assist() -> Tuple[bool, str]:
    """Launch Windows Quick Assist."""
    try:
        subprocess.Popen(["quickassist.exe"])
        return True, "Launched Quick Assist"
    except FileNotFoundError:
        try:
            os.startfile("ms-quick-assist:")  # type: ignore[attr-defined]
            return True, "Launched Quick Assist via URI"
        except OSError as exc:
            return False, f"Quick Assist is not installed or unavailable: {exc}"
    except OSError as exc:
        return False, f"Failed to launch Quick Assist: {exc}"


def launch_remote_assistance() -> Tuple[bool, str]:
    """Launch Windows Remote Assistance (msra.exe)."""
    try:
        subprocess.Popen(["msra.exe"])
        return True, "Launched Windows Remote Assistance"
    except OSError as exc:
        return False, f"Failed to launch Remote Assistance: {exc}"


def _normalize_termsrv_target(host: str) -> str:
    clean = host.strip()
    if clean.upper().startswith("TERMSRV/"):
        return f"TERMSRV/{clean[8:]}"
    return f"TERMSRV/{clean}"


def list_rdp_credentials() -> List[str]:
    """Return saved TERMSRV/* targets from Windows Credential Manager via cmdkey."""
    res = run(["cmdkey", "/list"], timeout=15)
    if res.returncode != 0:
        return []
    targets: List[str] = []
    for line in res.stdout.splitlines():
        m = re.search(r"(TERMSRV/[^\s]+)", line, flags=re.IGNORECASE)
        if m:
            target = m.group(1).strip()
            if target not in targets:
                targets.append(target)
    return targets


def save_rdp_credential(host: str, user: str, password: str) -> Tuple[bool, str]:
    """Store a TERMSRV credential in Windows Credential Manager via cmdkey."""
    clean_host = host.strip()
    clean_user = user.strip()
    if not clean_host:
        return False, "Host is required."
    if not clean_user:
        return False, "Username is required."
    target = _normalize_termsrv_target(clean_host)
    res = run(
        ["cmdkey", f"/generic:{target}", f"/user:{clean_user}", f"/pass:{password}"],
        timeout=15,
    )
    if res.returncode == 0:
        return True, f"Saved credential for {target}"
    msg = (res.stderr or res.stdout).strip() or f"cmdkey exited with code {res.returncode}"
    return False, msg


def delete_rdp_credential(host: str) -> Tuple[bool, str]:
    """Delete a TERMSRV credential from Windows Credential Manager via cmdkey."""
    clean_host = host.strip()
    if not clean_host:
        return False, "Host is required."
    target = _normalize_termsrv_target(clean_host)
    res = run(["cmdkey", f"/delete:{target}"], timeout=15)
    if res.returncode == 0:
        return True, f"Deleted credential for {target}"
    msg = (res.stderr or res.stdout).strip() or f"cmdkey exited with code {res.returncode}"
    return False, msg


def _delete_reg_tree(winreg_mod: Any, root: Any, subkey: str) -> int:
    """Recursively delete all subkeys of root\\subkey, returning count deleted."""
    deleted = 0
    try:
        with winreg_mod.OpenKey(root, subkey, 0, winreg_mod.KEY_ALL_ACCESS) as key:
            child_names: List[str] = []
            idx = 0
            while True:
                try:
                    child_names.append(winreg_mod.EnumKey(key, idx))
                    idx += 1
                except OSError:
                    logger.debug("_delete_reg_tree: OSError ignored", exc_info=True)
                    break
            for child in child_names:
                child_path = f"{subkey}\\{child}"
                deleted += _delete_reg_tree(winreg_mod, root, child_path)
                winreg_mod.DeleteKey(key, child)
                deleted += 1
    except FileNotFoundError:
        return 0
    return deleted


def clear_mstsc_history() -> Tuple[bool, str]:
    """Clear mstsc MRU values under Default and saved entries under Servers."""
    try:
        import winreg
    except ImportError:
        return False, "winreg is only available on Windows."

    mru_cleared = 0
    servers_cleared = 0
    try:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                _MSTSC_DEFAULT_KEY,
                0,
                winreg.KEY_ALL_ACCESS,
            ) as key:
                value_names: List[str] = []
                idx = 0
                while True:
                    try:
                        name, _, _ = winreg.EnumValue(key, idx)
                        value_names.append(name)
                        idx += 1
                    except OSError:
                        logger.debug("clear_mstsc_history: OSError ignored", exc_info=True)
                        break
                for name in value_names:
                    if name.upper().startswith("MRU"):
                        winreg.DeleteValue(key, name)
                        mru_cleared += 1
        except FileNotFoundError:
            logger.debug("clear_mstsc_history: FileNotFoundError ignored", exc_info=True)

        servers_cleared = _delete_reg_tree(
            winreg, winreg.HKEY_CURRENT_USER, _MSTSC_SERVERS_KEY
        )
        return (
            True,
            f"Cleared {mru_cleared} MRU entr{'y' if mru_cleared == 1 else 'ies'} "
            f"and {servers_cleared} server key{'s' if servers_cleared != 1 else ''}.",
        )
    except OSError as exc:
        logger.warning("Failed to clear mstsc history: %s", exc)
        return False, f"Failed to clear mstsc history: {exc}"
