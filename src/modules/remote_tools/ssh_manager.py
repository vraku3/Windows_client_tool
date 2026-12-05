"""Qt-free SSH client, key manager, ~/.ssh/config, authorized_keys, SCP, WinRS,
and multi-protocol reachability probe engine.

Strictly standalone Windows 10/11 client / workgroup scope.
Uses only native ssh, ssh-keygen, scp, winrs, ping, and socket.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from core.run import run
from core.system_paths import cmd_exe

logger = logging.getLogger(__name__)

_KEY_PREFIXES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-",
    "sk-ssh-ed25519@",
    "sk-ecdsa-sha2-",
    "ssh-dss",
)

_SAFE_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

_PROTOCOL_PORTS: List[Tuple[str, int]] = [
    ("RDP", 3389),
    ("SSH", 22),
    ("SMB", 445),
    ("WinRM HTTP", 5985),
    ("WinRM HTTPS", 5986),
    ("HTTP", 80),
    ("HTTPS", 443),
]

#: The remote host's own PowerShell, by name: WinRS runs it THERE.
_REMOTE_PS = "powershell"

WINRS_PRESETS: List[Tuple[str, str]] = [
    ("System Info", "systeminfo"),
    ("Uptime", "net statistics workstation"),
    (
        "Disk Space",
        # Runs on the REMOTE host over WinRS, so its own PATH applies there.
        _REMOTE_PS + ' -NoProfile -Command "Get-CimInstance Win32_LogicalDisk -Filter \'DriveType=3\' '
        '| Select-Object DeviceID,@{N=\'FreeGB\';E={[math]::Round($_.FreeSpace/1GB,1)}},'
        '@{N=\'SizeGB\';E={[math]::Round($_.Size/1GB,1)}} | Format-Table -AutoSize"',
    ),
    ("Running Services", "sc query state= running"),
    ("IP Config", "ipconfig /all"),
    ("Restart PC", "shutdown /r /t 10"),
]


# ---------------------------------------------------------------------------
# SSH Keys
# ---------------------------------------------------------------------------


@dataclass
class SshKeyInfo:
    """Metadata describing a local SSH key pair."""

    name: str
    private_path: str
    public_path: str
    key_type: str = ""
    fingerprint: str = ""
    comment: str = ""
    has_public: bool = False


def default_ssh_dir() -> Path:
    return Path.home() / ".ssh"


def _fingerprint_for_key(path: Path) -> str:
    try:
        res = run(["ssh-keygen", "-lf", str(path)], timeout=8)
    except OSError:
        return ""
    if res.returncode != 0:
        return ""
    parts = res.stdout.strip().split()
    # Format: "<bits> <SHA256:...> <comment> (<TYPE>)"
    if len(parts) >= 2:
        return parts[1]
    return res.stdout.strip()


def read_public_key(path: str | Path) -> str:
    """Read and return the stripped content of an SSH public key file."""
    return Path(path).read_text(encoding="utf-8", errors="replace").strip()


def list_ssh_keys(ssh_dir: Optional[str | Path] = None) -> List[SshKeyInfo]:
    """List SSH keys in ssh_dir (defaults to ~/.ssh)."""
    base = Path(ssh_dir) if ssh_dir is not None else default_ssh_dir()
    if not base.is_dir():
        return []

    seen: set[str] = set()
    keys: List[SshKeyInfo] = []

    for pub in sorted(base.glob("*.pub")):
        stem = pub.stem
        seen.add(stem)
        priv = base / stem
        key_type = ""
        comment = ""
        try:
            content = read_public_key(pub)
            parts = content.split(None, 2)
            if len(parts) >= 1:
                key_type = parts[0]
            if len(parts) >= 3:
                comment = parts[2]
        except OSError:
            logger.debug("list_ssh_keys: OSError ignored", exc_info=True)

        fp = _fingerprint_for_key(pub)
        keys.append(
            SshKeyInfo(
                name=stem,
                private_path=str(priv) if priv.exists() else "",
                public_path=str(pub),
                key_type=key_type,
                fingerprint=fp,
                comment=comment,
                has_public=True,
            )
        )

    # Also detect standard private keys without a matching .pub file
    for entry in sorted(base.iterdir()):
        if not entry.is_file():
            continue
        name = entry.name
        if (
            name in seen
            or name.endswith(".pub")
            or name in {"config", "known_hosts", "known_hosts.old", "authorized_keys"}
        ):
            continue
        try:
            head = entry.read_bytes()[:64]
        except OSError:
            logger.debug("list_ssh_keys: OSError ignored", exc_info=True)
            continue
        if b"PRIVATE KEY" in head:
            keys.append(
                SshKeyInfo(
                    name=name,
                    private_path=str(entry),
                    public_path="",
                    key_type="private",
                    fingerprint="",
                    comment="",
                    has_public=False,
                )
            )

    return keys


def generate_ed25519_key(
    name: str,
    comment: str = "",
    passphrase: str = "",
    ssh_dir: Optional[str | Path] = None,
) -> Tuple[bool, str]:
    """Generate an ed25519 key pair in ssh_dir using native ssh-keygen."""
    clean_name = name.strip()
    if not clean_name or not _SAFE_KEY_NAME_RE.match(clean_name) or clean_name in {".", ".."}:
        return False, "Invalid key name. Use letters, digits, '.', '_', or '-'."

    base = Path(ssh_dir) if ssh_dir is not None else default_ssh_dir()
    base.mkdir(parents=True, exist_ok=True)
    dest = base / clean_name
    if dest.exists() or (base / f"{clean_name}.pub").exists():
        return False, f"Key '{clean_name}' already exists in {base}."

    argv = ["ssh-keygen", "-t", "ed25519", "-f", str(dest), "-N", passphrase]
    if comment.strip():
        argv.extend(["-C", comment.strip()])

    try:
        res = run(argv, timeout=30)
    except OSError as exc:
        return False, f"ssh-keygen unavailable: {exc}"

    if res.returncode == 0:
        return True, str(dest)
    msg = (res.stderr or res.stdout).strip() or f"ssh-keygen failed (code {res.returncode})"
    return False, msg


# ---------------------------------------------------------------------------
# ~/.ssh/config parser & editor
# ---------------------------------------------------------------------------


@dataclass
class SshConfigEntry:
    """Single Host block in ~/.ssh/config."""

    host: str
    hostname: str = ""
    user: str = ""
    port: int = 22
    identity_file: str = ""


def default_ssh_config_path() -> Path:
    return default_ssh_dir() / "config"


def _split_directive(line: str) -> Optional[Tuple[str, str]]:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    m = re.match(r"^([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.+)$", stripped)
    if not m:
        return None
    key = m.group(1).lower()
    val = m.group(2).strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        val = val[1:-1]
    return key, val


def parse_ssh_config(path: Optional[str | Path] = None) -> List[SshConfigEntry]:
    """Parse Host blocks from ~/.ssh/config into SshConfigEntry objects."""
    target = Path(path) if path is not None else default_ssh_config_path()
    if not target.exists():
        return []
    try:
        text = target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("Failed to read SSH config %s: %s", target, exc)
        return []

    entries: List[SshConfigEntry] = []
    current: Optional[SshConfigEntry] = None

    for raw in text.splitlines():
        parsed = _split_directive(raw)
        if not parsed:
            continue
        key, val = parsed
        if key == "host":
            if current is not None:
                entries.append(current)
            current = SshConfigEntry(host=val)
        elif current is not None:
            if key == "hostname":
                current.hostname = val
            elif key == "user":
                current.user = val
            elif key == "port":
                try:
                    p = int(val)
                    if 1 <= p <= 65535:
                        current.port = p
                except ValueError:
                    logger.debug("parse_ssh_config: ValueError ignored", exc_info=True)
            elif key == "identityfile":
                current.identity_file = val

    if current is not None:
        entries.append(current)

    return entries


def _render_ssh_config_block(entry: SshConfigEntry) -> List[str]:
    lines = [f"Host {entry.host.strip()}"]
    if entry.hostname.strip():
        lines.append(f"    HostName {entry.hostname.strip()}")
    if entry.user.strip():
        lines.append(f"    User {entry.user.strip()}")
    if entry.port and int(entry.port) != 22:
        lines.append(f"    Port {int(entry.port)}")
    if entry.identity_file.strip():
        idf = entry.identity_file.strip()
        if " " in idf and not (idf.startswith('"') and idf.endswith('"')):
            idf = f'"{idf}"'
        lines.append(f"    IdentityFile {idf}")
    return lines


def _find_host_block_span(lines: List[str], host: str) -> Optional[Tuple[int, int]]:
    """Return (start_idx, end_idx) of the Host block matching `host`, or None."""
    target = host.strip()
    start: Optional[int] = None
    for idx, raw in enumerate(lines):
        parsed = _split_directive(raw)
        if parsed and parsed[0] == "host":
            if start is not None:
                return start, idx
            if parsed[1].strip() == target:
                start = idx
    if start is not None:
        return start, len(lines)
    return None


def upsert_ssh_config_entry(
    entry: SshConfigEntry,
    path: Optional[str | Path] = None,
) -> Path:
    """Insert or update a Host block in ~/.ssh/config, preserving unrelated blocks."""
    target = Path(path) if path is not None else default_ssh_config_path()
    target.parent.mkdir(parents=True, exist_ok=True)

    if target.exists():
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    else:
        lines = []

    block = _render_ssh_config_block(entry)
    span = _find_host_block_span(lines, entry.host)
    if span is not None:
        start, end = span
        # Keep a trailing blank line if there was one before the next Host block
        had_trailing_blank = end > start and end < len(lines) and lines[end - 1].strip() == ""
        replacement = block + ([""] if had_trailing_blank else [])
        new_lines = lines[:start] + replacement + lines[end:]
    else:
        new_lines = list(lines)
        if new_lines and new_lines[-1].strip() != "":
            new_lines.append("")
        new_lines.extend(block)

    content = "\n".join(new_lines).rstrip("\n") + "\n"
    target.write_text(content, encoding="utf-8")
    return target


def delete_ssh_config_entry(
    host: str,
    path: Optional[str | Path] = None,
) -> bool:
    """Remove a Host block from ~/.ssh/config. Returns True if removed."""
    target = Path(path) if path is not None else default_ssh_config_path()
    if not target.exists():
        return False
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    span = _find_host_block_span(lines, host)
    if span is None:
        return False
    start, end = span
    new_lines = lines[:start] + lines[end:]
    # Trim leading/duplicate blank lines left behind
    while new_lines and new_lines[0].strip() == "":
        new_lines.pop(0)
    content = ("\n".join(new_lines).rstrip("\n") + "\n") if new_lines else ""
    target.write_text(content, encoding="utf-8")
    return True


# ---------------------------------------------------------------------------
# authorized_keys management
# ---------------------------------------------------------------------------


def authorized_keys_path(admin_file: bool = False) -> Path:
    if admin_file:
        program_data = os.environ.get("ProgramData") or r"C:\ProgramData"
        return Path(program_data) / "ssh" / "administrators_authorized_keys"
    return default_ssh_dir() / "authorized_keys"


def read_authorized_keys(
    admin_file: bool = False,
    path: Optional[str | Path] = None,
) -> Tuple[List[str], str]:
    """Return (list_of_keys, file_path_str) for user or admin authorized_keys."""
    target = Path(path) if path is not None else authorized_keys_path(admin_file=admin_file)
    if not target.exists():
        return [], str(target)
    try:
        raw_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        logger.warning("Cannot read %s: %s", target, exc)
        return [], str(target)
    keys = [
        line.strip()
        for line in raw_lines
        if line.strip() and not line.strip().startswith("#")
    ]
    return keys, str(target)


def add_authorized_key(
    pubkey: str,
    admin_file: bool = False,
    path: Optional[str | Path] = None,
) -> Tuple[bool, str]:
    """Append a public key to user or administrators authorized_keys."""
    clean = " ".join(pubkey.strip().splitlines()).strip()
    if not clean:
        return False, "Public key is empty."
    if not any(clean.startswith(prefix) for prefix in _KEY_PREFIXES):
        return False, "Unrecognized SSH public key format (expected ssh-ed25519, ssh-rsa, ecdsa-sha2-*, etc.)."

    target = Path(path) if path is not None else authorized_keys_path(admin_file=admin_file)
    try:
        existing, _ = read_authorized_keys(admin_file=admin_file, path=target)
        if clean in existing:
            return False, "This key is already present in authorized_keys."
        target.parent.mkdir(parents=True, exist_ok=True)
        existing_text = target.read_text(encoding="utf-8", errors="replace") if target.exists() else ""
        if existing_text and not existing_text.endswith("\n"):
            existing_text += "\n"
        target.write_text(existing_text + clean + "\n", encoding="utf-8")
        return True, f"Added key to {target}"
    except OSError as exc:
        return False, f"Failed to write {target}: {exc}"


def remove_authorized_key(
    index: int,
    admin_file: bool = False,
    path: Optional[str | Path] = None,
) -> Tuple[bool, str]:
    """Remove the index-th active key from authorized_keys."""
    target = Path(path) if path is not None else authorized_keys_path(admin_file=admin_file)
    if not target.exists():
        return False, f"File does not exist: {target}"
    try:
        raw_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return False, f"Failed to read {target}: {exc}"

    active_idx = 0
    removed = False
    new_lines: List[str] = []
    for line in raw_lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            if active_idx == index:
                removed = True
                active_idx += 1
                continue
            active_idx += 1
        new_lines.append(line)

    if not removed:
        return False, f"Key index {index} out of range."

    try:
        content = ("\n".join(new_lines) + "\n") if new_lines else ""
        target.write_text(content, encoding="utf-8")
        return True, f"Removed key #{index + 1} from {target}"
    except OSError as exc:
        return False, f"Failed to update {target}: {exc}"


# ---------------------------------------------------------------------------
# SSH execution & SCP
# ---------------------------------------------------------------------------


def _ssh_target(host: str, user: str = "") -> str:
    clean_host = host.strip()
    clean_user = user.strip()
    if clean_user and "@" not in clean_host:
        return f"{clean_user}@{clean_host}"
    return clean_host


def build_ssh_argv(
    host: str,
    user: str = "",
    port: int = 22,
    identity_file: str = "",
    command: str = "",
    batch_mode: bool = False,
) -> List[str]:
    argv = ["ssh"]
    if batch_mode:
        argv.extend(["-o", "BatchMode=yes", "-o", "ConnectTimeout=8"])
    if port and int(port) != 22:
        argv.extend(["-p", str(int(port))])
    if identity_file.strip():
        argv.extend(["-i", identity_file.strip()])
    argv.append(_ssh_target(host, user))
    if command:
        argv.append(command)
    return argv


def run_ssh_command(
    host: str,
    command: str,
    user: str = "",
    port: int = 22,
    identity_file: str = "",
    timeout: int = 30,
) -> Tuple[int, str]:
    """Run a one-shot non-interactive SSH command and return (returncode, output)."""
    if not host.strip():
        return -1, "Host is required."
    if not command.strip():
        return -1, "Command is required."
    argv = build_ssh_argv(
        host=host,
        user=user,
        port=port,
        identity_file=identity_file,
        command=command,
        batch_mode=True,
    )
    try:
        res = run(argv, timeout=float(timeout))
    except OSError as exc:
        return -1, f"ssh executable not available: {exc}"
    combined = (res.stdout or "") + (res.stderr or "")
    return res.returncode, combined


def open_ssh_terminal(
    host: str,
    user: str = "",
    port: int = 22,
    identity_file: str = "",
) -> Tuple[bool, str]:
    """Open an interactive SSH session, preferring Windows Terminal (wt.exe) over cmd.exe."""
    if not host.strip():
        return False, "Host is required."
    ssh_argv = build_ssh_argv(
        host=host,
        user=user,
        port=port,
        identity_file=identity_file,
        batch_mode=False,
    )
    wt = shutil.which("wt.exe")
    try:
        if wt:
            subprocess.Popen([wt, "new-tab", "--"] + ssh_argv)
            return True, f"Opened SSH session to {host} in Windows Terminal"
        creationflags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
        subprocess.Popen([cmd_exe(), "/k"] + ssh_argv, creationflags=creationflags)
        return True, f"Opened SSH session to {host} in Command Prompt"
    except OSError as exc:
        return False, f"Failed to launch SSH terminal: {exc}"


def scp_transfer(
    direction: str,
    local_path: str,
    remote_spec: str,
    port: int = 22,
    identity_file: str = "",
    timeout: int = 120,
) -> Tuple[bool, str]:
    """Copy files via native scp. direction must be 'upload' or 'download'."""
    dir_norm = direction.strip().lower()
    if dir_norm not in ("upload", "download"):
        return False, f"Invalid direction '{direction}'. Expected 'upload' or 'download'."
    if not local_path.strip() or not remote_spec.strip():
        return False, "Both local path and remote specification are required."

    argv = ["scp", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    if port and int(port) != 22:
        argv.extend(["-P", str(int(port))])
    if identity_file.strip():
        argv.extend(["-i", identity_file.strip()])
    if dir_norm == "upload" and os.path.isdir(local_path):
        argv.append("-r")

    if dir_norm == "upload":
        argv.extend([local_path, remote_spec])
    else:
        argv.extend([remote_spec, local_path])

    try:
        res = run(argv, timeout=float(timeout))
    except OSError as exc:
        return False, f"scp executable not available: {exc}"

    output = ((res.stdout or "") + (res.stderr or "")).strip()
    if res.returncode == 0:
        return True, output or f"SCP {dir_norm} completed successfully."
    return False, output or f"scp exited with code {res.returncode}"


# ---------------------------------------------------------------------------
# WinRS execution
# ---------------------------------------------------------------------------


def run_winrs_command(
    host: str,
    command: str,
    port: int = 5985,
    use_https: bool = False,
    timeout: int = 30,
) -> Tuple[int, str]:
    """Execute a command via native Windows Remote Shell (winrs)."""
    clean_host = host.strip()
    clean_cmd = command.strip()
    if not clean_host:
        return -1, "Host is required."
    if not clean_cmd:
        return -1, "Command is required."

    scheme = "https" if use_https else "http"
    default_port = 5986 if use_https else 5985
    if use_https or (port and int(port) != default_port):
        remote = f"{scheme}://{clean_host}:{int(port)}"
    else:
        remote = clean_host

    try:
        res = run(["winrs", f"-r:{remote}", clean_cmd], timeout=float(timeout))
    except OSError as exc:
        return -1, f"winrs executable not available: {exc}"
    combined = (res.stdout or "") + (res.stderr or "")
    return res.returncode, combined


# ---------------------------------------------------------------------------
# Multi-Protocol Reachability Probe
# ---------------------------------------------------------------------------


@dataclass
class ProtocolProbe:
    """Result of probing one protocol/port against a host."""

    protocol: str
    port: Optional[int]
    reachable: bool
    rtt_ms: Optional[float]
    detail: str


def _probe_icmp(host: str, timeout: float) -> ProtocolProbe:
    timeout_ms = max(200, int(timeout * 1000))
    start = time.perf_counter()
    try:
        res = run(
            ["ping", "-n", "1", "-w", str(timeout_ms), host],
            timeout=max(3.0, timeout + 2.0),
        )
    except OSError as exc:
        return ProtocolProbe("ICMP Ping", None, False, None, f"ping unavailable: {exc}")

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
    if res.returncode == 0:
        # Parse e.g. "time=2ms", "time<1ms", "Zeit=2ms"
        m = re.search(r"(?:time|zeit|temps|tiempo)[=<]\s*(\d+(?:\.\d+)?)\s*ms", res.stdout, re.IGNORECASE)
        rtt = float(m.group(1)) if m else elapsed_ms
        return ProtocolProbe("ICMP Ping", None, True, rtt, f"Reply ({rtt:.1f} ms)")
    return ProtocolProbe("ICMP Ping", None, False, None, "No ICMP reply")


def _probe_tcp(protocol: str, host: str, port: int, timeout: float) -> ProtocolProbe:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            rtt = round((time.perf_counter() - start) * 1000.0, 1)
            return ProtocolProbe(protocol, port, True, rtt, f"Open ({rtt:.1f} ms)")
    except socket.timeout:
        return ProtocolProbe(protocol, port, False, None, "Timed out")
    except socket.gaierror as exc:
        return ProtocolProbe(protocol, port, False, None, f"DNS error: {exc}")
    except ConnectionRefusedError:
        return ProtocolProbe(protocol, port, False, None, "Connection refused")
    except OSError as exc:
        return ProtocolProbe(protocol, port, False, None, str(exc))


def probe_host_protocols(host: str, timeout: float = 1.2) -> List[ProtocolProbe]:
    """Probe ICMP ping + 7 TCP ports (3389, 22, 445, 5985, 5986, 80, 443) in parallel."""
    clean_host = host.strip()
    if not clean_host:
        return [
            ProtocolProbe("ICMP Ping", None, False, None, "Host is empty"),
            *[
                ProtocolProbe(proto, port, False, None, "Host is empty")
                for proto, port in _PROTOCOL_PORTS
            ],
        ]

    with ThreadPoolExecutor(max_workers=8) as pool:
        icmp_fut = pool.submit(_probe_icmp, clean_host, timeout)
        tcp_futs = [
            pool.submit(_probe_tcp, proto, clean_host, port, timeout)
            for proto, port in _PROTOCOL_PORTS
        ]
        results: List[ProtocolProbe] = [icmp_fut.result()]
        for fut in tcp_futs:
            results.append(fut.result())
    return results
