"""Columnar PacketStore with LRU deep-dissection cache and stream indexing."""
from __future__ import annotations

from array import array
from collections import OrderedDict
import threading
from typing import Any, Callable, Optional

from modules.packet_analyzer.store.color_rules import match_color_rule
from modules.packet_analyzer.store.models import (
    EXPERT_MASK_PKTMON_DROP,
    FastDissectResult,
    PacketRecord,
    ProtocolLayer,
)
from modules.packet_analyzer.store.resolvers import NameResolver


class PacketStore:
    """High-performance columnar storage for captured or loaded packets.

    Stores primitives in `array.array` and strings/bytes in parallel lists so
    100,000+ packets stay lightweight and fast to filter without instantiating
    millions of protocol-tree objects.
    """

    DEFAULT_MAX_PACKETS = 100_000
    DEEP_CACHE_CAPACITY = 2048

    def __init__(self, max_packets: int = DEFAULT_MAX_PACKETS) -> None:
        self._lock = threading.RLock()
        self.max_packets = max_packets
        self.resolver = NameResolver()
        self._deep_dissector: Optional[Callable[[bytes, int, int], tuple[ProtocolLayer, ...]]] = None
        self._init_columns()

    def _init_columns(self) -> None:
        self.timestamps = array("d")
        self.delta_times = array("d")
        self.lengths = array("I")
        self.cap_lengths = array("I")
        self.link_types = array("H")
        self.src_ports = array("i")
        self.dst_ports = array("i")
        self.stream_ids = array("i")
        self.color_rule_ids = array("h")
        self.tcp_flags = array("H")
        self.tcp_seqs = array("Q")
        self.tcp_acks = array("Q")
        self.tcp_wins = array("I")
        self.tcp_payload_lens = array("I")
        self.ip_protos = array("H")
        self.ip_ttls = array("H")
        self.expert_masks = array("H")
        self.process_pids = array("i")

        self.srcs: list[str] = []
        self.dsts: list[str] = []
        self.protocols: list[str] = []
        self.protocols_stacks: list[str] = []
        self.infos: list[str] = []
        self.process_names: list[str] = []
        self.raw_frames: list[bytes] = []
        self.app_meta: list[Optional[dict[str, Any]]] = []

        self.marked: set[int] = set()
        self.ignored: set[int] = set()
        self.time_ref_idx: Optional[int] = None
        self.disabled_color_rules: set[int] = set()
        self.comments: dict[int, str] = {}
        self.drop_reasons: dict[int, str] = {}

        self._stream_key_to_id: dict[tuple, int] = {}
        self._next_stream_id: int = 0
        self._deep_cache: OrderedDict[int, tuple[ProtocolLayer, ...]] = OrderedDict()
        self._first_timestamp: Optional[float] = None
        self._last_timestamp: Optional[float] = None
        self.truncated_count: int = 0

    def set_deep_dissector(
        self, fn: Callable[[bytes, int, int], tuple[ProtocolLayer, ...]]
    ) -> None:
        self._deep_dissector = fn

    def __len__(self) -> int:
        return len(self.timestamps)

    @property
    def first_timestamp(self) -> float:
        return self._first_timestamp if self._first_timestamp is not None else 0.0

    def clear(self) -> None:
        with self._lock:
            self._init_columns()
            self.resolver.clear()

    def _assign_stream_id(self, stream_key: Optional[tuple]) -> int:
        if stream_key is None:
            return -1
        sid = self._stream_key_to_id.get(stream_key)
        if sid is None:
            sid = self._next_stream_id
            self._next_stream_id += 1
            self._stream_key_to_id[stream_key] = sid
        return sid

    def append_batch(self, batch: list[FastDissectResult]) -> tuple[int, int]:
        """Append pre-dissected packets; returns `(start_idx, end_idx_exclusive)`."""
        with self._lock:
            start = len(self.timestamps)
            for item in batch:
                if len(self.timestamps) >= self.max_packets:
                    self.truncated_count += 1
                    continue

                ts = item.timestamp
                if self._first_timestamp is None:
                    self._first_timestamp = ts
                    delta = 0.0
                else:
                    delta = max(0.0, ts - (self._last_timestamp or ts))
                self._last_timestamp = ts

                idx = len(self.timestamps)
                sid = self._assign_stream_id(item.stream_key)
                expert_mask = 0
                if item.drop_reason:
                    expert_mask |= EXPERT_MASK_PKTMON_DROP
                    self.drop_reasons[idx] = item.drop_reason
                if item.comment:
                    self.comments[idx] = item.comment

                # Passive DNS / TLS SNI learning
                if item.app_meta:
                    sni = item.app_meta.get("tls.handshake.sni")
                    if sni and item.dst:
                        self.resolver.learn(item.dst, str(sni))
                    ans_ips = item.app_meta.get("dns.a")
                    qname = item.app_meta.get("dns.qry.name")
                    if ans_ips and qname:
                        for ip in ans_ips:
                            self.resolver.learn(str(ip), str(qname))

                color_idx = match_color_rule(
                    item.protocol,
                    item.protocols_stack,
                    item.tcp_flags,
                    expert_mask,
                    item.app_meta,
                    item.dst,
                    disabled_rules=self.disabled_color_rules,
                )

                self.timestamps.append(ts)
                self.delta_times.append(delta)
                self.lengths.append(max(0, item.length))
                self.cap_lengths.append(max(0, item.cap_length))
                self.link_types.append(item.link_type & 0xFFFF)
                self.src_ports.append(item.src_port)
                self.dst_ports.append(item.dst_port)
                self.stream_ids.append(sid)
                self.color_rule_ids.append(color_idx)
                self.tcp_flags.append(item.tcp_flags & 0xFFFF)
                self.tcp_seqs.append(item.tcp_seq & 0xFFFFFFFF)
                self.tcp_acks.append(item.tcp_ack & 0xFFFFFFFF)
                self.tcp_wins.append(max(0, item.tcp_win))
                self.tcp_payload_lens.append(max(0, item.tcp_payload_len))
                self.ip_protos.append(item.ip_proto & 0xFFFF)
                self.ip_ttls.append(item.ip_ttl & 0xFFFF)
                self.expert_masks.append(expert_mask)
                self.process_pids.append(item.process_pid)

                self.srcs.append(item.src)
                self.dsts.append(item.dst)
                self.protocols.append(item.protocol)
                self.protocols_stacks.append(item.protocols_stack)
                self.infos.append(item.info)
                self.process_names.append(item.process_name)
                self.raw_frames.append(item.raw_bytes)
                self.app_meta.append(item.app_meta)

            return start, len(self.timestamps)

    def set_expert_mask(self, idx: int, mask_bits: int) -> None:
        """OR expert bits onto packet `idx` and refresh its color rule."""
        with self._lock:
            if 0 <= idx < len(self.expert_masks):
                new_mask = self.expert_masks[idx] | mask_bits
                self.expert_masks[idx] = new_mask
                self.color_rule_ids[idx] = match_color_rule(
                    self.protocols[idx],
                    self.protocols_stacks[idx],
                    self.tcp_flags[idx],
                    new_mask,
                    self.app_meta[idx],
                    self.dsts[idx],
                    disabled_rules=self.disabled_color_rules,
                )

    def recompute_colors(self, disabled_rules: set[int]) -> None:
        with self._lock:
            self.disabled_color_rules = set(disabled_rules)
            for i in range(len(self.timestamps)):
                self.color_rule_ids[i] = match_color_rule(
                    self.protocols[i],
                    self.protocols_stacks[i],
                    self.tcp_flags[i],
                    self.expert_masks[i],
                    self.app_meta[i],
                    self.dsts[i],
                    disabled_rules=self.disabled_color_rules,
                )

    def set_app_meta_value(self, idx: int, key: str, value: Any) -> None:
        with self._lock:
            if 0 <= idx < len(self.app_meta):
                meta = self.app_meta[idx]
                if meta is None:
                    meta = {}
                    self.app_meta[idx] = meta
                meta[key] = value

    def toggle_mark(self, idx: int) -> bool:
        with self._lock:
            if idx in self.marked:
                self.marked.remove(idx)
                return False
            self.marked.add(idx)
            return True

    def toggle_ignore(self, idx: int) -> bool:
        with self._lock:
            if idx in self.ignored:
                self.ignored.remove(idx)
                return False
            self.ignored.add(idx)
            return True

    def toggle_time_ref(self, idx: int) -> Optional[int]:
        with self._lock:
            self.time_ref_idx = None if self.time_ref_idx == idx else idx
            return self.time_ref_idx

    def set_comment(self, idx: int, text: str) -> None:
        with self._lock:
            text = text.strip()
            if text:
                self.comments[idx] = text
            else:
                self.comments.pop(idx, None)

    def get_record(self, idx: int) -> PacketRecord:
        with self._lock:
            return PacketRecord(
                index=idx,
                timestamp=self.timestamps[idx],
                delta_time=self.delta_times[idx],
                length=self.lengths[idx],
                cap_length=self.cap_lengths[idx],
                link_type=self.link_types[idx],
                src=self.srcs[idx],
                dst=self.dsts[idx],
                src_port=self.src_ports[idx],
                dst_port=self.dst_ports[idx],
                protocol=self.protocols[idx],
                protocols_stack=self.protocols_stacks[idx],
                info=self.infos[idx],
                stream_id=self.stream_ids[idx],
                color_rule_idx=self.color_rule_ids[idx],
                tcp_flags=self.tcp_flags[idx],
                expert_mask=self.expert_masks[idx],
                process_pid=self.process_pids[idx],
                process_name=self.process_names[idx],
                raw_bytes=self.raw_frames[idx],
                marked=(idx in self.marked),
                comment=self.comments.get(idx, ""),
                drop_reason=self.drop_reasons.get(idx, ""),
                app_meta=dict(self.app_meta[idx]) if self.app_meta[idx] else {},
            )

    def get_layers(self, idx: int) -> tuple[ProtocolLayer, ...]:
        """Return full protocol layer tree for packet `idx`, LRU-cached."""
        with self._lock:
            cached = self._deep_cache.get(idx)
            if cached is not None:
                self._deep_cache.move_to_end(idx)
                return cached
            raw = self.raw_frames[idx]
            link_type = self.link_types[idx]
            frame_num = idx + 1

        if self._deep_dissector is None:
            return ()
        layers = self._deep_dissector(raw, link_type, frame_num)
        with self._lock:
            self._deep_cache[idx] = layers
            if len(self._deep_cache) > self.DEEP_CACHE_CAPACITY:
                self._deep_cache.popitem(last=False)
        return layers
