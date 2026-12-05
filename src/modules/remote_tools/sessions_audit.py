"""Qt-free engine for Active Remote Sessions, 3rd-Party Remote Apps, VPN/Mesh
interfaces, and Remote Authentication History on standalone Windows 10/11 PCs.

Strictly ConstrainedLanguage-safe: uses only native Windows CLI tools
(`qwinsta`, `tsdiscon`, `logoff`, `msg`, `wevtutil`, `sc.exe`) and `psutil`.
Never imports `pythoncom` or PyQt6.
"""
from __future__ import annotations

import logging
import re
import socket
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Local TCP ports mapped to their remote access protocol.
_REMOTE_TCP_PORTS: Dict[int, str] = {
    3389: "RDP",
    22: "SSH",
    445: "SMB",
    5985: "WinRM",
    5986: "WinRM",
}

# Known 3rd-party remote control, game streaming, and VNC applications.
# Tuple format: (display_name, category, process_names, service_names, unique_ports)
# Only globally distinctive ports are listed in `unique_ports` to avoid false
# positives (e.g. Parsec's port 8000 is omitted from standalone port-only matching
# and is instead reported whenever owned by a detected Parsec PID).
_THIRD_PARTY_CATALOG: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...], Tuple[int, ...]], ...] = (
    ("AnyDesk", "Remote Control", ("anydesk.exe",), ("AnyDesk",), (7070,)),
    (
        "TeamViewer",
        "Remote Control",
        ("teamviewer.exe", "teamviewer_service.exe", "tv_w32.exe", "tv_x64.exe"),
        ("TeamViewer",),
        (5938,),
    ),
    ("RustDesk", "Remote Control", ("rustdesk.exe",), ("RustDesk",), (21115, 21116, 21117)),
    ("Parsec", "Game Streaming", ("parsecd.exe", "pservice.exe"), ("Parsec",), ()),
    (
        "Sunshine",
        "Game Streaming",
        ("sunshine.exe", "sunshinesvc.exe"),
        ("SunshineService", "sunshinesvc"),
        (47984, 47989, 47990),
    ),
    ("Moonlight", "Game Streaming", ("moonlight.exe",), (), ()),
    (
        "Chrome Remote Desktop",
        "Remote Control",
        ("remoting_host.exe", "remoting_desktop.exe"),
        ("chromoting",),
        (),
    ),
    ("TightVNC", "VNC", ("tvnserver.exe",), ("tvnserver",), ()),
    (
        "RealVNC",
        "VNC",
        ("vncserver.exe", "vncserverui.exe", "vncagent.exe"),
        ("vncserver", "VNC Server"),
        (),
    ),
    ("MeshCentral", "Remote Control", ("meshagent.exe",), ("Mesh Agent", "MeshAgent"), ()),
)

# Known VPN & Mesh overlay network products.
# Tuple format: (product_name, interface_keywords, service_names)
_VPN_MESH_CATALOG: Tuple[Tuple[str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    ("Tailscale", ("tailscale",), ("Tailscale",)),
    ("ZeroTier", ("zerotier",), ("ZeroTierOneService",)),
    ("WireGuard", ("wireguard", "wg0", "wg-"), ("WireGuardManager",)),
    ("NordVPN Meshnet", ("nordlynx", "nordvpn"), ("nordvpn-service",)),
    ("Hamachi", ("hamachi",), ("Hamachi2Svc",)),
)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class ActiveSession:
    session_type: str  # "RDP" | "SSH" | "SMB" | "WinRM"
    session_id: str
    username: str
    state: str
    remote_ip: str
    detail: str


@dataclass
class ThirdPartyRemoteApp:
    name: str
    category: str  # "Remote Control" | "Game Streaming" | "VNC"
    running: bool
    service_name: str
    service_status: str
    pids: List[int] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)


@dataclass
class VpnMeshInterface:
    product: str
    interface_name: str
    ips: List[str] = field(default_factory=list)
    status: str = "Unknown"


@dataclass
class AuthLogEntry:
    timestamp: str
    source: str  # "RDP" | "Security" | "OpenSSH"
    event_id: int
    outcome: str  # "Success" | "Failed" | "Info"
    user: str
    remote_ip: str
    message: str


# ---------------------------------------------------------------------------
# Subprocess helper
# ---------------------------------------------------------------------------


def _run_cmd(args: Sequence[str], timeout: int = 15) -> Tuple[int, str, str]:
    """Run a native Windows command without a console window."""
    try:
        proc = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return -1, "", f"Command not found: {args[0]}"
    except subprocess.TimeoutExpired:
        return -2, "", f"Command timed out: {' '.join(args)}"
    except OSError as exc:
        return -3, "", str(exc)


def _read_custom_rdp_port() -> int:
    """Return configured RDP PortNumber from HKLM, defaulting to 3389."""
    try:
        import winreg

        path = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            port = int(winreg.QueryValueEx(key, "PortNumber")[0])
            if 1 <= port <= 65535:
                return port
    except Exception:
        logger.warning("_read_custom_rdp_port: import() failed", exc_info=True)
    return 3389


# ---------------------------------------------------------------------------
# 1. Active Remote Sessions
# ---------------------------------------------------------------------------


def _normalize_session_state(raw: str) -> str:
    low = raw.strip().lower()
    if low == "disc":
        return "Disconnected"
    if low == "active":
        return "Active"
    if low == "listen":
        return "Listen"
    return raw.strip()


def parse_qwinsta(output: str) -> List[ActiveSession]:
    """Parse `qwinsta` output into `ActiveSession` entries for remote/RDP sessions.

    Skips system listeners (`services`, `rdp-tcp` in Listen state), the local
    physical `console` session, and blank header lines. Includes active RDP
    sessions (`rdp-tcp#N`) and disconnected user sessions (`Disc` with a
    username, which typically represent disconnected RDP sessions).
    """
    sessions: List[ActiveSession] = []
    if not output:
        return sessions

    for raw_line in output.splitlines():
        if not raw_line.strip():
            continue
        upper = raw_line.upper()
        if "SESSIONNAME" in upper and "STATE" in upper:
            continue

        # Leading '>' marks the caller's current session in qwinsta output.
        has_leading_blank_session = raw_line.startswith("  ") and not raw_line.lstrip().startswith(">")
        cleaned = raw_line.lstrip(">")
        tokens = cleaned.split()
        if len(tokens) < 3:
            continue

        session_name = ""
        username = ""
        session_id = ""
        state = ""
        extra = ""

        if has_leading_blank_session:
            # Blank SESSIONNAME column: USERNAME ID STATE [TYPE [DEVICE]]
            if tokens[1].isdigit():
                username = tokens[0]
                session_id = tokens[1]
                state = tokens[2]
                extra = " ".join(tokens[3:])
            else:
                continue
        else:
            # SESSIONNAME present:
            # Either SESSIONNAME ID STATE (no username, e.g. services / rdp-tcp)
            # or SESSIONNAME USERNAME ID STATE [TYPE [DEVICE]]
            if tokens[1].isdigit():
                # No username (system/listener row like `services 0 Disc` or `rdp-tcp 65536 Listen`).
                continue
            if len(tokens) >= 4 and tokens[2].isdigit():
                session_name = tokens[0]
                username = tokens[1]
                session_id = tokens[2]
                state = tokens[3]
                extra = " ".join(tokens[4:])
            else:
                continue

        sname_low = session_name.lower()
        state_norm = _normalize_session_state(state)
        if not username:
            continue
        if state_norm.lower() == "listen":
            continue
        if sname_low in ("console", "services"):
            continue

        detail_parts = []
        if session_name:
            detail_parts.append(session_name)
        else:
            detail_parts.append("Disconnected RDP session")
        if extra:
            detail_parts.append(extra)

        sessions.append(
            ActiveSession(
                session_type="RDP",
                session_id=session_id,
                username=username,
                state=state_norm,
                remote_ip="",
                detail=" ".join(detail_parts),
            )
        )
    return sessions


def list_active_sessions() -> Tuple[List[ActiveSession], List[str]]:
    """Combine `qwinsta` RDP sessions with established TCP sessions on remote ports."""
    errors: List[str] = []
    sessions: List[ActiveSession] = []

    rc, out, err = _run_cmd(["qwinsta"], timeout=10)
    if rc == 0:
        sessions.extend(parse_qwinsta(out))
    else:
        msg = (err or out).strip() or f"qwinsta exited with code {rc}"
        errors.append(f"qwinsta: {msg}")

    rdp_port = _read_custom_rdp_port()
    port_map = dict(_REMOTE_TCP_PORTS)
    port_map[rdp_port] = "RDP"

    try:
        import psutil

        conns = psutil.net_connections(kind="tcp")
    except Exception as exc:
        errors.append(f"TCP connections: {exc}")
        return sessions, errors

    rdp_remote_ips: List[str] = []
    seen_tcp_keys = set()

    for conn in conns:
        if conn.status != psutil.CONN_ESTABLISHED:
            continue
        if not conn.laddr or not conn.raddr:
            continue
        lport = conn.laddr.port
        proto = port_map.get(lport)
        if not proto:
            continue
        rip = conn.raddr.ip
        rport = conn.raddr.port
        if rip in ("127.0.0.1", "::1", "0.0.0.0", "::"):
            continue

        if proto == "RDP":
            rdp_remote_ips.append(rip)
            continue

        key = (proto, lport, rip, rport)
        if key in seen_tcp_keys:
            continue
        seen_tcp_keys.add(key)

        proc_detail = f"Local :{lport} <- {rip}:{rport}"
        username = "-"
        if conn.pid:
            proc_detail += f" (PID {conn.pid})"
            try:
                proc = psutil.Process(conn.pid)
                pname = proc.name()
                if pname:
                    proc_detail = f"{pname} | {proc_detail}"
                try:
                    username = proc.username() or "-"
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    logger.debug("list_active_sessions: (psutil.AccessDenied, psutil.NoSuchProcess) ignored", exc_info=True)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                logger.debug("list_active_sessions: (psutil.NoSuchProcess, psutil.AccessDenied) ignored", exc_info=True)

        sessions.append(
            ActiveSession(
                session_type=proto,
                session_id=f"tcp:{lport}->{rport}",
                username=username,
                state="Established",
                remote_ip=rip,
                detail=proc_detail,
            )
        )

    # Enrich active qwinsta RDP sessions with remote IPs from established RDP sockets.
    ip_iter = iter(rdp_remote_ips)
    for sess in sessions:
        if sess.session_type == "RDP" and sess.state == "Active" and not sess.remote_ip:
            next_ip = next(ip_iter, None)
            if next_ip:
                sess.remote_ip = next_ip

    # Any remaining established RDP TCP connections not matched to a qwinsta row.
    for extra_ip in ip_iter:
        sessions.append(
            ActiveSession(
                session_type="RDP",
                session_id=f"tcp:{rdp_port}",
                username="-",
                state="Established",
                remote_ip=extra_ip,
                detail=f"Established RDP socket on port {rdp_port}",
            )
        )

    return sessions, errors


def _validate_rdp_session_id(session_id: str) -> Optional[str]:
    sid = str(session_id).strip()
    if not sid or not sid.isdigit():
        return None
    return sid


def disconnect_session(session_id: str) -> Tuple[bool, str]:
    """Disconnect an RDP session using native `tsdiscon`."""
    sid = _validate_rdp_session_id(session_id)
    if not sid:
        return False, f"Invalid numeric RDP session ID: {session_id!r}"
    rc, out, err = _run_cmd(["tsdiscon", sid], timeout=15)
    if rc == 0:
        return True, f"Disconnected session {sid}."
    detail = (err or out).strip() or f"tsdiscon exited with code {rc}"
    return False, f"Failed to disconnect session {sid}: {detail}"


def logoff_session(session_id: str) -> Tuple[bool, str]:
    """Log off an RDP session using native `logoff`."""
    sid = _validate_rdp_session_id(session_id)
    if not sid:
        return False, f"Invalid numeric RDP session ID: {session_id!r}"
    rc, out, err = _run_cmd(["logoff", sid], timeout=15)
    if rc == 0:
        return True, f"Logged off session {sid}."
    detail = (err or out).strip() or f"logoff exited with code {rc}"
    return False, f"Failed to log off session {sid}: {detail}"


def send_session_message(session_id: str, text: str) -> Tuple[bool, str]:
    """Send a popup message to an RDP session using native `msg`."""
    sid = _validate_rdp_session_id(session_id)
    if not sid:
        return False, f"Invalid numeric RDP session ID: {session_id!r}"
    body = text.strip()
    if not body:
        return False, "Message text cannot be empty."
    rc, out, err = _run_cmd(["msg", sid, body], timeout=15)
    if rc == 0:
        return True, f"Message sent to session {sid}."
    detail = (err or out).strip() or f"msg exited with code {rc}"
    return False, f"Failed to send message to session {sid}: {detail}"


# ---------------------------------------------------------------------------
# 2. 3rd-Party Remote Apps & Game Streaming Detector
# ---------------------------------------------------------------------------


def _match_third_party_apps(
    proc_map: Dict[str, List[int]],
    service_map: Dict[str, str],
    pid_ports: Dict[int, List[int]],
    all_listen_ports: set,
) -> List[ThirdPartyRemoteApp]:
    """Pure matching helper used by `detect_third_party_remote` and unit tests."""
    found: List[ThirdPartyRemoteApp] = []

    for name, category, proc_names, svc_names, unique_ports in _THIRD_PARTY_CATALOG:
        pids: List[int] = []
        for pname in proc_names:
            pids.extend(proc_map.get(pname.lower(), ()))
        pids = sorted(set(pids))

        matched_svc = ""
        svc_status = "Not Installed"
        for sname in svc_names:
            st = service_map.get(sname.lower())
            if st is not None:
                matched_svc = sname
                svc_status = st
                break

        ports_set = set()
        for pid in pids:
            ports_set.update(pid_ports.get(pid, ()))
        for up in unique_ports:
            if up in all_listen_ports:
                ports_set.add(up)
        ports = sorted(ports_set)

        is_installed_svc = bool(matched_svc)
        is_running = bool(pids) or svc_status.lower() == "running" or bool(ports)

        if is_running or is_installed_svc:
            found.append(
                ThirdPartyRemoteApp(
                    name=name,
                    category=category,
                    running=is_running,
                    service_name=matched_svc,
                    service_status=svc_status,
                    pids=pids,
                    ports=ports,
                )
            )

    found.sort(key=lambda a: (not a.running, a.name.lower()))
    return found


def detect_third_party_remote() -> List[ThirdPartyRemoteApp]:
    """Detect installed or running 3rd-party remote control / streaming / VNC apps."""
    import psutil

    proc_map: Dict[str, List[int]] = {}
    try:
        for proc in psutil.process_iter(["pid", "name"]):
            info = proc.info
            pname = (info.get("name") or "").lower()
            pid = info.get("pid")
            if pname and pid is not None:
                proc_map.setdefault(pname, []).append(int(pid))
    except Exception as exc:
        logger.warning("Process enumeration failed during 3rd-party remote scan: %s", exc)

    service_map: Dict[str, str] = {}
    for _, _, _, svc_names, _ in _THIRD_PARTY_CATALOG:
        for sname in svc_names:
            try:
                svc = psutil.win_service_get(sname)
                service_map[sname.lower()] = svc.status()
            except psutil.NoSuchProcess:
                logger.debug("detect_third_party_remote: psutil.NoSuchProcess ignored", exc_info=True)
                continue
            except Exception as exc:
                logger.debug("Could not query service %s: %s", sname, exc)

    pid_ports: Dict[int, List[int]] = {}
    all_listen_ports: set = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.laddr and (conn.status == psutil.CONN_LISTEN or conn.type == socket.SOCK_DGRAM):
                port = conn.laddr.port
                if conn.status == psutil.CONN_LISTEN:
                    all_listen_ports.add(port)
                if conn.pid:
                    pid_ports.setdefault(int(conn.pid), []).append(port)
    except Exception as exc:
        logger.debug("Socket enumeration failed during 3rd-party remote scan: %s", exc)

    return _match_third_party_apps(proc_map, service_map, pid_ports, all_listen_ports)


def stop_remote_app(app: ThirdPartyRemoteApp, disable_service: bool = False) -> Tuple[bool, str]:
    """Stop a 3rd-party remote app's service and/or processes, optionally disabling its service."""
    import psutil

    notes: List[str] = []
    any_error = False

    if app.service_name:
        if app.service_status.lower() == "running":
            rc, out, err = _run_cmd(["sc.exe", "stop", app.service_name], timeout=20)
            if rc == 0:
                notes.append(f"Stopped service '{app.service_name}'")
            else:
                any_error = True
                detail = (err or out).strip() or f"exit {rc}"
                notes.append(f"Could not stop service '{app.service_name}': {detail}")
        if disable_service:
            rc, out, err = _run_cmd(
                ["sc.exe", "config", app.service_name, "start=", "disabled"], timeout=15
            )
            if rc == 0:
                notes.append(f"Disabled service '{app.service_name}'")
            else:
                any_error = True
                detail = (err or out).strip() or f"exit {rc}"
                notes.append(f"Could not disable service '{app.service_name}': {detail}")

    terminated = 0
    for pid in app.pids:
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            terminated += 1
        except psutil.NoSuchProcess:
            logger.debug("stop_remote_app: psutil.NoSuchProcess ignored", exc_info=True)
            continue
        except psutil.AccessDenied:
            any_error = True
            notes.append(f"Access denied terminating PID {pid}")
        except Exception as exc:
            any_error = True
            notes.append(f"Failed to terminate PID {pid}: {exc}")

    if terminated:
        notes.append(f"Terminated {terminated} process(es)")

    if not notes:
        return True, f"{app.name} was already stopped."

    return (not any_error), "; ".join(notes)


# ---------------------------------------------------------------------------
# 3. VPN & Mesh Interface Detector
# ---------------------------------------------------------------------------


def _match_vpn_mesh(
    if_addrs: Dict[str, List[Any]],
    if_stats: Dict[str, Any],
    service_map: Dict[str, str],
) -> List[VpnMeshInterface]:
    """Pure matching helper used by `detect_vpn_mesh` and unit tests."""
    results: List[VpnMeshInterface] = []
    seen_products = set()

    for ifname, addrs in if_addrs.items():
        low = ifname.lower()
        for product, keywords, _ in _VPN_MESH_CATALOG:
            if any(kw in low for kw in keywords):
                ips: List[str] = []
                for addr in addrs:
                    fam = getattr(addr, "family", None)
                    ip = getattr(addr, "address", "") or ""
                    if not ip:
                        continue
                    if fam == socket.AF_INET:
                        ips.append(ip)
                    elif fam == socket.AF_INET6 and not ip.lower().startswith("fe80"):
                        ips.append(ip.split("%")[0])
                stat = if_stats.get(ifname)
                if stat is not None:
                    status = "Up" if getattr(stat, "isup", False) else "Down"
                else:
                    status = "Unknown"
                results.append(
                    VpnMeshInterface(
                        product=product,
                        interface_name=ifname,
                        ips=ips,
                        status=status,
                    )
                )
                seen_products.add(product)
                break

    for product, _, svc_names in _VPN_MESH_CATALOG:
        if product in seen_products:
            continue
        for sname in svc_names:
            st = service_map.get(sname.lower())
            if st is not None:
                results.append(
                    VpnMeshInterface(
                        product=product,
                        interface_name=f"Service: {sname}",
                        ips=[],
                        status="Running" if st.lower() == "running" else f"Service {st}",
                    )
                )
                break

    results.sort(key=lambda v: (v.status != "Up", v.product.lower()))
    return results


def detect_vpn_mesh() -> List[VpnMeshInterface]:
    """Detect active or installed VPN / Mesh overlay interfaces and services."""
    import psutil

    try:
        if_addrs = psutil.net_if_addrs()
    except Exception as exc:
        logger.warning("Failed to enumerate network interfaces: %s", exc)
        if_addrs = {}

    try:
        if_stats = psutil.net_if_stats()
    except Exception as exc:
        logger.debug("Failed to read interface stats: %s", exc)
        if_stats = {}

    service_map: Dict[str, str] = {}
    for _, _, svc_names in _VPN_MESH_CATALOG:
        for sname in svc_names:
            try:
                svc = psutil.win_service_get(sname)
                service_map[sname.lower()] = svc.status()
            except psutil.NoSuchProcess:
                logger.debug("detect_vpn_mesh: psutil.NoSuchProcess ignored", exc_info=True)
                continue
            except Exception as exc:
                logger.debug("Could not query VPN service %s: %s", sname, exc)

    return _match_vpn_mesh(if_addrs, if_stats, service_map)


# ---------------------------------------------------------------------------
# 4. Remote Authentication History (Event Logs via wevtutil)
# ---------------------------------------------------------------------------

_SSH_USER_IP_RE = re.compile(
    r"(?P<verb>Accepted|Failed)\s+\S+\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)",
    re.IGNORECASE,
)


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _format_event_timestamp(raw: str) -> str:
    if not raw:
        return ""
    # e.g. 2026-11-30T19:12:34.1234567Z -> 2026-11-30 19:12:34
    cleaned = raw.replace("T", " ").rstrip("Z")
    if "." in cleaned:
        cleaned = cleaned.split(".", 1)[0]
    return cleaned


def parse_auth_event_xml(xml_text: str, source: str) -> List[AuthLogEntry]:
    """Parse `wevtutil qe /f:xml` output into `AuthLogEntry` items."""
    entries: List[AuthLogEntry] = []
    text = (xml_text or "").strip()
    if not text:
        return entries

    wrapped = f"<Events>{text}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        logger.warning("Failed to parse %s event XML: %s", source, exc)
        return entries

    for ev in root:
        if _local_tag(ev.tag) != "Event":
            continue

        event_id = 0
        timestamp = ""
        event_data: Dict[str, str] = {}
        anon_data: List[str] = []
        user_data: Dict[str, str] = {}

        for child in ev:
            cname = _local_tag(child.tag)
            if cname == "System":
                for sub in child:
                    sname = _local_tag(sub.tag)
                    if sname == "EventID" and (sub.text or "").strip().isdigit():
                        event_id = int(sub.text.strip())
                    elif sname == "TimeCreated":
                        timestamp = _format_event_timestamp(sub.attrib.get("SystemTime", ""))
            elif cname == "EventData":
                for sub in child:
                    if _local_tag(sub.tag) == "Data":
                        val = (sub.text or "").strip()
                        name = sub.attrib.get("Name")
                        if name:
                            event_data[name] = val
                        else:
                            anon_data.append(val)
            elif cname == "UserData":
                for sub in child.iter():
                    st = _local_tag(sub.tag)
                    if sub.text and sub.text.strip():
                        user_data[st] = sub.text.strip()

        if source == "RDP":
            if event_id != 1149:
                continue
            user = user_data.get("Param1", "")
            domain = user_data.get("Param2", "")
            remote_ip = user_data.get("Param3", "")
            full_user = f"{domain}\\{user}" if domain and user else (user or "-")
            entries.append(
                AuthLogEntry(
                    timestamp=timestamp,
                    source="RDP",
                    event_id=event_id,
                    outcome="Success",
                    user=full_user,
                    remote_ip=remote_ip or "-",
                    message=f"RDP authentication succeeded for {full_user}",
                )
            )
        elif source == "Security":
            logon_type = event_data.get("LogonType", "")
            user = event_data.get("TargetUserName", "") or "-"
            domain = event_data.get("TargetDomainName", "")
            full_user = f"{domain}\\{user}" if domain and user != "-" else user
            remote_ip = event_data.get("IpAddress", "") or "-"
            if event_id == 4624:
                if logon_type != "10":
                    continue
                entries.append(
                    AuthLogEntry(
                        timestamp=timestamp,
                        source="Security",
                        event_id=4624,
                        outcome="Success",
                        user=full_user,
                        remote_ip=remote_ip,
                        message=f"RemoteInteractive (RDP) logon succeeded (LogonType 10)",
                    )
                )
            elif event_id == 4625:
                status = event_data.get("SubStatus") or event_data.get("Status") or ""
                lt_note = f"LogonType {logon_type}" if logon_type else "Logon failed"
                msg = f"Logon failed ({lt_note})"
                if status:
                    msg += f" — status {status}"
                entries.append(
                    AuthLogEntry(
                        timestamp=timestamp,
                        source="Security",
                        event_id=4625,
                        outcome="Failed",
                        user=full_user,
                        remote_ip=remote_ip,
                        message=msg,
                    )
                )
        elif source == "OpenSSH":
            payload = event_data.get("payload") or (anon_data[0] if anon_data else "")
            if not payload:
                continue
            low = payload.lower()
            user = "-"
            remote_ip = "-"
            match = _SSH_USER_IP_RE.search(payload)
            if match:
                user = match.group("user")
                remote_ip = match.group("ip")
            if "accepted" in low:
                outcome = "Success"
            elif "failed" in low or "invalid" in low:
                outcome = "Failed"
            else:
                outcome = "Info"
            entries.append(
                AuthLogEntry(
                    timestamp=timestamp,
                    source="OpenSSH",
                    event_id=event_id,
                    outcome=outcome,
                    user=user,
                    remote_ip=remote_ip,
                    message=payload,
                )
            )

    return entries


def read_remote_auth_history(
    days: int = 7, max_events: int = 100
) -> Tuple[List[AuthLogEntry], List[str]]:
    """Read remote authentication events from RDP, Security, and OpenSSH channels."""
    ms = max(1, int(days)) * 86_400_000
    per_channel = max(10, int(max_events))

    queries = [
        (
            "RDP",
            "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
            f"*[System[(EventID=1149) and TimeCreated[timediff(@SystemTime) <= {ms}]]]",
        ),
        (
            "Security",
            "Security",
            f"*[System[((EventID=4624) or (EventID=4625)) and TimeCreated[timediff(@SystemTime) <= {ms}]]]",
        ),
        (
            "OpenSSH",
            "OpenSSH/Operational",
            f"*[System[TimeCreated[timediff(@SystemTime) <= {ms}]]]",
        ),
    ]

    entries: List[AuthLogEntry] = []
    errors: List[str] = []

    for source, channel, xpath in queries:
        rc, out, err = _run_cmd(
            [
                "wevtutil",
                "qe",
                channel,
                f"/q:{xpath}",
                f"/c:{per_channel}",
                "/rd:true",
                "/f:xml",
            ],
            timeout=20,
        )
        if rc != 0:
            err_text = (err or out).strip()
            low = err_text.lower()
            if "access is denied" in low or "privilege" in low:
                errors.append(f"{source} log ({channel}): Access denied — run as Administrator to read.")
            elif "could not be found" in low or "not found" in low:
                # Channel absent (e.g., OpenSSH server not installed): benign on standalone PCs.
                logger.debug("Event channel %s not present: %s", channel, err_text)
            else:
                errors.append(f"{source} log: {err_text or f'wevtutil exited {rc}'}")
            continue

        entries.extend(parse_auth_event_xml(out, source))

    entries.sort(key=lambda e: e.timestamp, reverse=True)
    return entries[:max_events], errors
