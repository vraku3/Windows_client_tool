"""Optional on-demand tshark bridge for full 3,000+ protocol Wireshark dissection."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Optional

from modules.packet_analyzer.capture.backends import find_wireshark_binary
from modules.packet_analyzer.store.models import ProtocolField, ProtocolLayer
import logging

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000


def is_tshark_available() -> bool:
    return bool(find_wireshark_binary("tshark.exe"))


def _dict_to_fields(obj: dict, prefix: str = "") -> tuple[ProtocolField, ...]:
    fields: list[ProtocolField] = []
    for k, v in obj.items():
        if k.endswith("_raw"):
            continue
        if isinstance(v, dict):
            children = _dict_to_fields(v, prefix=k)
            fields.append(
                ProtocolField(
                    name=k,
                    display_name=k,
                    value="",
                    raw_value="",
                    byte_offset=0,
                    byte_length=0,
                    description="Decoded by Wireshark tshark engine.",
                    children=children,
                )
            )
        else:
            val_str = str(v)
            fields.append(
                ProtocolField(
                    name=k,
                    display_name=k,
                    value=val_str,
                    raw_value=v,
                    byte_offset=0,
                    byte_length=0,
                    description="Decoded by Wireshark tshark engine.",
                )
            )
    return tuple(fields)


def _merge_dup_pairs(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            if not isinstance(out[k], list):
                out[k] = [out[k]]
            out[k].append(v)
        else:
            out[k] = v
    return out


def dissect_packet_with_tshark(
    pcap_path: str | Path, frame_number: int
) -> Optional[tuple[ProtocolLayer, ...]]:
    """Run `tshark -r <pcap> -Y "frame.number == N" -T json` for full 3,000+ protocol tree."""
    tshark = find_wireshark_binary("tshark.exe")
    if not tshark:
        return None
    try:
        res = subprocess.run(
            [tshark, "-r", str(pcap_path), "-Y", f"frame.number == {frame_number}", "-T", "json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL,
            timeout=8,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return None
        data = json.loads(res.stdout, object_pairs_hook=_merge_dup_pairs)
        if not data:
            return None
        layers_dict = data[0].get("_source", {}).get("layers", {})
        layers: list[ProtocolLayer] = []
        for lname, lval in layers_dict.items():
            if isinstance(lval, dict):
                layers.append(
                    ProtocolLayer(
                        name=lname.lower(),
                        display_name=f"{lname.upper()} (tshark)",
                        summary=f"Dissected by Wireshark tshark ({len(lval)} fields)",
                        byte_offset=0,
                        byte_length=0,
                        fields=_dict_to_fields(lval),
                    )
                )
        return tuple(layers) if layers else None
    except Exception:
        logger.warning("dissect_packet_with_tshark: falling back after an error", exc_info=True)
        return None
