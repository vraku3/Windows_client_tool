"""Abstract interfaces and data types for capture backends."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass(slots=True)
class RawPacket:
    """One captured or read wire frame."""

    timestamp: float
    raw_bytes: bytes
    orig_length: int
    link_type: int = 1  # 1 = LINKTYPE_ETHERNET, 101 = LINKTYPE_RAW
    comment: str = ""
    drop_reason: str = ""
    process_pid: int = -1
    process_name: str = ""


@dataclass(frozen=True, slots=True)
class CaptureInterface:
    """A selectable Windows network interface."""

    id: str  # backend-specific id or friendly adapter name
    name: str  # human-friendly name, e.g. "Ethernet" / "Wi-Fi"
    description: str = ""
    ipv4: str = ""
    ipv6: str = ""
    mac: str = ""
    is_up: bool = True
    is_loopback: bool = False
    pktmon_id: str = ""
    tshark_id: str = ""

    @property
    def display_label(self) -> str:
        ip_part = self.ipv4 or self.ipv6 or "No IP"
        state = "" if self.is_up else " [Down]"
        return f"{self.name} ({ip_part}){state}"


@dataclass(frozen=True, slots=True)
class BackendInfo:
    """Result of probing a capture backend on the local Windows host."""

    tier: int
    id: str  # "tshark" | "pktmon" | "scapy" | "raw_socket"
    display_name: str
    available: bool
    requires_admin: bool
    detail: str
    binary_path: str = ""
    version: str = ""
    supports_bpf: bool = False
    supports_l2: bool = True
    supports_deep_tshark: bool = False


@dataclass(slots=True)
class CaptureOptions:
    """User-selected live capture settings."""

    interface: CaptureInterface
    bpf_filter: str = ""
    promiscuous: bool = True
    max_packets: int = 100_000
    max_seconds: int = 0  # 0 = unlimited
    capture_drops_all_layers: bool = False  # PktMon optional drop-trace mode
    resolve_processes: bool = True
    extra: dict = field(default_factory=dict)


class CaptureBackend(ABC):
    """Base contract for all Windows capture backends."""

    tier: int = 99
    backend_id: str = "base"
    display_name: str = "Base"
    requires_admin: bool = True

    @classmethod
    @abstractmethod
    def probe(cls) -> BackendInfo:
        """Probe whether this backend is usable on the current Windows machine."""

    @abstractmethod
    def start(
        self,
        options: CaptureOptions,
        on_batch: Callable[[list[RawPacket]], None],
        on_status: Optional[Callable[[str], None]] = None,
    ) -> None:
        """Start capturing (blocking until stop() is called or limit hit)."""

    @abstractmethod
    def stop(self) -> None:
        """Idempotently stop the active capture and release OS resources."""
