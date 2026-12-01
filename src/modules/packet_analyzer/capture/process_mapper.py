"""Windows Process-to-Packet attribution using psutil.net_connections()."""
from __future__ import annotations

import socket
import threading
import time
from typing import Optional

import psutil


def _norm_ip(ip: str) -> str:
    ip = ip.strip().lower()
    if "%" in ip:
        ip = ip.split("%", 1)[0]
    if ip.startswith("::ffff:"):
        return ip[7:]
    return ip


class ProcessMapper:
    """Maps packet 5-tuples to local Windows PID and executable name.

    Uses `psutil.net_connections(kind="inet")` (native Windows
    GetExtendedTcpTable / GetExtendedUdpTable, zero PowerShell, 100% SAC-safe).
    """

    REFRESH_INTERVAL_S = 0.5
    CLOSED_TTL_S = 8.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_refresh: float = 0.0
        # (proto, lip, lport, rip, rport) -> (pid, name, expires_at)
        self._exact: dict[tuple[str, str, int, str, int], tuple[int, str, float]] = {}
        # (proto, lip, lport) -> (pid, name, expires_at)
        self._local: dict[tuple[str, str, int], tuple[int, str, float]] = {}
        # pid -> (name, create_time)
        self._pid_names: dict[int, tuple[str, float]] = {}
        self._local_ips: set[str] = {"127.0.0.1", "::1", "0.0.0.0", "::"}

    def _resolve_pid_name(self, pid: Optional[int]) -> tuple[int, str]:
        if pid is None or pid < 0:
            return -1, ""
        if pid == 0:
            return 0, "System Idle"
        if pid == 4:
            return 4, "System (Kernel)"
        cached = self._pid_names.get(pid)
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            try:
                ctime = proc.create_time()
            except (psutil.AccessDenied, OSError):
                ctime = 0.0
            if cached is not None and cached[1] == ctime and cached[0] == name:
                return pid, cached[0]
            self._pid_names[pid] = (name, ctime)
            return pid, name
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            if cached is not None:
                return pid, cached[0]
            return pid, f"PID {pid}"

    def refresh(self, force: bool = False) -> None:
        now = time.monotonic()
        with self._lock:
            if not force and (now - self._last_refresh) < self.REFRESH_INTERVAL_S:
                return
            self._last_refresh = now

        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            return

        expires = now + self.CLOSED_TTL_S
        new_exact: dict[tuple[str, str, int, str, int], tuple[int, str, float]] = {}
        new_local: dict[tuple[str, str, int], tuple[int, str, float]] = {}

        for c in conns:
            if not c.laddr:
                continue
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            lip = _norm_ip(c.laddr.ip)
            lport = int(c.laddr.port)
            pid, name = self._resolve_pid_name(c.pid)
            if pid < 0:
                continue

            entry = (pid, name, expires)
            self._local_ips.add(lip)
            new_local[(proto, lip, lport)] = entry
            new_local[(proto, "*", lport)] = entry
            if c.raddr:
                rip = _norm_ip(c.raddr.ip)
                rport = int(c.raddr.port)
                new_exact[(proto, lip, lport, rip, rport)] = entry

        with self._lock:
            # Prune expired closed entries, then overlay active connections
            self._exact = {k: v for k, v in self._exact.items() if v[2] > now}
            self._local = {k: v for k, v in self._local.items() if v[2] > now}
            self._exact.update(new_exact)
            self._local.update(new_local)

    def lookup(
        self,
        proto: str,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
    ) -> tuple[int, str]:
        """Return `(pid, process_name)` for a packet's endpoints, or `(-1, "")`."""
        proto_u = proto.upper()
        if proto_u not in ("TCP", "UDP"):
            return -1, ""
        if src_port < 0 or dst_port < 0:
            return -1, ""

        self.refresh(force=False)
        s_ip = _norm_ip(src_ip)
        d_ip = _norm_ip(dst_ip)

        with self._lock:
            hit = (
                self._exact.get((proto_u, s_ip, src_port, d_ip, dst_port))
                or self._exact.get((proto_u, d_ip, dst_port, s_ip, src_port))
                or self._local.get((proto_u, s_ip, src_port))
                or self._local.get((proto_u, d_ip, dst_port))
                or (self._local.get((proto_u, "*", src_port)) if s_ip in self._local_ips else None)
                or (self._local.get((proto_u, "*", dst_port)) if d_ip in self._local_ips else None)
            )
            if hit is not None:
                return hit[0], hit[1]
        return -1, ""
