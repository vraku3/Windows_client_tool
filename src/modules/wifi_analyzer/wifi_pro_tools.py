"""Qt-free Wi-Fi Pro Tools: channel congestion scoring, security auditing,
and Gaming Anti-Stutter background-scan toggle.

Strictly standalone Windows 10/11 client / workgroup scope.
Qt-free, COM-free, and ConstrainedLanguage-safe.
"""
from __future__ import annotations

import logging
import re
import subprocess
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000

BAND_24 = "2.4 GHz"
BAND_5 = "5 GHz"
BAND_6 = "6 GHz"
BANDS: Tuple[str, ...] = (BAND_24, BAND_5, BAND_6)

#: Non-overlapping 2.4 GHz channels.
CHANNELS_24GHZ: Tuple[int, ...] = (1, 6, 11)

#: Standard 5 GHz 20 MHz channels across UNII-1, UNII-2A/2C (DFS), and UNII-3.
CHANNELS_5GHZ_UNII1: Tuple[int, ...] = (36, 40, 44, 48)
CHANNELS_5GHZ_DFS: Tuple[int, ...] = (
    52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
)
CHANNELS_5GHZ_UNII3: Tuple[int, ...] = (149, 153, 157, 161, 165)
CHANNELS_5GHZ: Tuple[int, ...] = (
    CHANNELS_5GHZ_UNII1 + CHANNELS_5GHZ_DFS + CHANNELS_5GHZ_UNII3
)
DFS_5GHZ_SET = frozenset(CHANNELS_5GHZ_DFS)

#: Standard 6 GHz Preferred Scanning Channels (PSC).
CHANNELS_6GHZ_PSC: Tuple[int, ...] = (
    5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229,
)

_HIDDEN_SSIDS = frozenset({"", "(hidden network)", "<hidden>"})

_NETSH_REFUSAL_PHRASES = (
    "no such wireless interface",
    "no wireless interface",
    "access is denied",
    "requires elevation",
    "must be run with elevated",
    "not running",
    "wlansvc",
    "invalid",
    "failed",
    "error",
)


@dataclass
class ChannelScore:
    """Congestion and recommendation score for a single Wi-Fi channel."""
    band: str
    channel: int
    congestion_score: float
    ap_count: int
    is_dfs: bool
    recommended: bool = False


# ── Field extraction helpers (accept both snake_case and netsh Title Case) ──

def _normalize_band(raw_band: Any, channel: Optional[int]) -> str:
    if raw_band is not None:
        text = str(raw_band).strip().lower()
        if text:
            m = re.search(r"(2\.4|5|6)", text)
            if m:
                val = m.group(1)
                if val == "2.4":
                    return BAND_24
                if val == "5":
                    return BAND_5
                if val == "6":
                    return BAND_6
    if channel is not None:
        if 1 <= channel <= 14:
            return BAND_24
        if 32 <= channel <= 177:
            return BAND_5
    return ""


def _extract_channel(net: Dict[str, Any]) -> Optional[int]:
    for key in ("channel", "Channel"):
        val = net.get(key)
        if val is not None and str(val).strip() != "":
            try:
                return int(str(val).strip())
            except (TypeError, ValueError):
                return None
    return None


def _extract_signal_pct(net: Dict[str, Any]) -> float:
    """Return signal strength normalized to 0.0..100.0 from signal_pct or rssi."""
    for key in ("signal_pct", "Signal %", "signal", "Signal"):
        val = net.get(key)
        if val is not None and str(val).strip() != "":
            s = str(val).strip().rstrip("%").strip()
            try:
                num = float(s)
                if num < 0:
                    # Treat negative numbers as dBm RSSI
                    return max(0.0, min(100.0, (num + 100.0) * 2.0))
                return max(0.0, min(100.0, num))
            except (TypeError, ValueError):
                logger.debug("_extract_signal_pct: (TypeError, ValueError) ignored", exc_info=True)
    for key in ("rssi", "RSSI", "rssi_dbm"):
        val = net.get(key)
        if val is not None and str(val).strip() != "":
            try:
                rssi = float(val)
                return max(0.0, min(100.0, (rssi + 100.0) * 2.0))
            except (TypeError, ValueError):
                logger.debug("_extract_signal_pct: (TypeError, ValueError) ignored", exc_info=True)
    return 50.0


def _extract_ssid(net: Dict[str, Any]) -> str:
    for key in ("ssid", "SSID"):
        val = net.get(key)
        if val is not None:
            return str(val).strip()
    return ""


def _extract_bssid(net: Dict[str, Any]) -> str:
    for key in ("bssid", "BSSID", "mac", "MAC"):
        val = net.get(key)
        if val is not None and str(val).strip():
            return str(val).strip().lower()
    return ""


def _extract_auth_enc(net: Dict[str, Any]) -> Tuple[str, str]:
    auth = ""
    for key in ("authentication", "Authentication", "auth", "Auth"):
        val = net.get(key)
        if val is not None and str(val).strip():
            auth = str(val).strip()
            break
    enc = ""
    for key in ("encryption", "Encryption", "security", "Security", "cipher", "Cipher"):
        val = net.get(key)
        if val is not None and str(val).strip():
            enc = str(val).strip()
            break
    # If only a combined "security" field was passed and auth is empty, use it
    if not auth and enc:
        auth = enc
        enc = ""
    return auth, enc


def _overlap_weight_24ghz(candidate_ch: int, ap_ch: int) -> float:
    """Spectral overlap weight for 2.4 GHz (22 MHz mask, 5 MHz channel spacing).

    Channels 5 or more apart do not overlap (weight 0.0).
    Same channel has weight 1.0; adjacent channels 1..4 away decay linearly.
    """
    if not (1 <= candidate_ch <= 14 and 1 <= ap_ch <= 14):
        return 0.0
    dist = abs(candidate_ch - ap_ch)
    if dist >= 5:
        return 0.0
    return 1.0 - 0.2 * dist


# ── 1. Channel Optimizer ────────────────────────────────────────────────────

def score_wifi_channels(
    networks: List[dict],
    avoid_dfs: bool = True,
) -> Dict[str, List[ChannelScore]]:
    """Score Wi-Fi channels across 2.4 GHz, 5 GHz, and 6 GHz bands.

    - 2.4 GHz scores channels 1, 6, 11 taking adjacent-channel spectral overlap
      (within ±4 channels) into account, weighted by signal strength.
    - 5 GHz scores standard UNII-1 (36–48), DFS UNII-2A/2C (52–144), and
      UNII-3 (149–165) channels. When ``avoid_dfs=True``, the recommended
      channel is chosen from non-DFS channels.
    - 6 GHz scores standard Preferred Scanning Channels (PSC) plus any
      additional observed 6 GHz channels.

    Exactly one channel per band is marked ``recommended=True``.
    """
    parsed_24: List[Tuple[int, float]] = []
    parsed_5: List[Tuple[int, float]] = []
    parsed_6: List[Tuple[int, float]] = []

    for net in networks or []:
        if not isinstance(net, dict):
            continue
        ch = _extract_channel(net)
        if ch is None:
            continue
        band = _normalize_band(net.get("band") or net.get("Band"), ch)
        sig = _extract_signal_pct(net)
        if band == BAND_24:
            parsed_24.append((ch, sig))
        elif band == BAND_5:
            parsed_5.append((ch, sig))
        elif band == BAND_6:
            parsed_6.append((ch, sig))

    # 2.4 GHz (channels 1, 6, 11 with adjacent overlap)
    scores_24: List[ChannelScore] = []
    for ch in CHANNELS_24GHZ:
        congestion = 0.0
        ap_count = 0
        for ap_ch, sig in parsed_24:
            w = _overlap_weight_24ghz(ch, ap_ch)
            if w > 0.0:
                congestion += sig * w
                ap_count += 1
        scores_24.append(ChannelScore(
            band=BAND_24,
            channel=ch,
            congestion_score=round(congestion, 2),
            ap_count=ap_count,
            is_dfs=False,
            recommended=False,
        ))

    # 5 GHz (36-48, 52-144 DFS, 149-165)
    scores_5: List[ChannelScore] = []
    for ch in CHANNELS_5GHZ:
        congestion = 0.0
        ap_count = 0
        for ap_ch, sig in parsed_5:
            if ap_ch == ch:
                congestion += sig
                ap_count += 1
        scores_5.append(ChannelScore(
            band=BAND_5,
            channel=ch,
            congestion_score=round(congestion, 2),
            ap_count=ap_count,
            is_dfs=(ch in DFS_5GHZ_SET),
            recommended=False,
        ))

    # 6 GHz (PSC + any observed 6 GHz channels)
    channels_6 = sorted(set(CHANNELS_6GHZ_PSC) | {ch for ch, _ in parsed_6})
    scores_6: List[ChannelScore] = []
    for ch in channels_6:
        congestion = 0.0
        ap_count = 0
        for ap_ch, sig in parsed_6:
            if ap_ch == ch:
                congestion += sig
                ap_count += 1
        scores_6.append(ChannelScore(
            band=BAND_6,
            channel=ch,
            congestion_score=round(congestion, 2),
            ap_count=ap_count,
            is_dfs=False,
            recommended=False,
        ))

    _mark_recommended(scores_24, avoid_dfs=False)
    _mark_recommended(scores_5, avoid_dfs=avoid_dfs)
    _mark_recommended(scores_6, avoid_dfs=False)

    return {
        BAND_24: scores_24,
        BAND_5: scores_5,
        BAND_6: scores_6,
    }


def _mark_recommended(scores: Sequence[ChannelScore], avoid_dfs: bool) -> None:
    if not scores:
        return
    candidates = [s for s in scores if not (avoid_dfs and s.is_dfs)]
    if not candidates:
        candidates = list(scores)
    best = min(candidates, key=lambda s: (s.congestion_score, s.ap_count, s.channel))
    best.recommended = True


# ── 2. Wi-Fi Security Auditor ───────────────────────────────────────────────

def _classify_weak_security(auth: str, enc: str) -> Optional[Tuple[str, str, str]]:
    """Return ``(label, severity, reason)`` if auth/enc is weak, else ``None``."""
    combined = f"{auth} {enc}".strip().lower()
    auth_l = auth.strip().lower()
    enc_l = enc.strip().lower()

    if not combined:
        return None

    # Enhanced Open (OWE) provides opportunistic encryption — do not flag as Open.
    is_owe = "owe" in combined or "enhanced open" in combined

    if "wep" in combined:
        return (
            "WEP",
            "critical",
            "WEP encryption is cryptographically broken and can be cracked in minutes.",
        )

    if not is_owe and (
        re.search(r"\bopen\b", auth_l)
        or enc_l == "none"
        or (auth_l == "none" and not enc_l)
        or (re.search(r"\bopen\b", combined) and "wpa" not in combined)
    ):
        return (
            "Open",
            "high",
            "Open (unencrypted) network exposes traffic to passive eavesdropping.",
        )

    if "tkip" in combined:
        return (
            "WPA-TKIP",
            "high",
            "TKIP cipher is deprecated and vulnerable to packet decryption attacks; use AES/CCMP.",
        )

    # Legacy WPA1 without WPA2/WPA3
    if (
        re.search(r"\bwpa\b", combined)
        and "wpa2" not in combined
        and "wpa3" not in combined
    ):
        return (
            "WPA-TKIP",
            "high",
            "Legacy WPA (v1) is deprecated; upgrade to WPA2-AES or WPA3.",
        )

    return None


def _security_signature(auth: str, enc: str) -> str:
    """Normalized security signature for Evil Twin comparison across BSSIDs."""
    a = re.sub(r"\s+", " ", auth.strip().upper())
    e = re.sub(r"\s+", " ", enc.strip().upper())
    if a and e and a != e:
        return f"{a} / {e}"
    return a or e or "UNKNOWN"


def audit_wifi_security(networks: List[dict]) -> List[dict]:
    """Audit visible Wi-Fi networks for weak security and potential Evil Twins.

    Detects:
    - Weak security: ``Open``, ``WEP``, ``WPA-TKIP`` (and legacy WPA1).
    - Potential Evil Twin: the same non-hidden SSID advertised across multiple
      BSSIDs with different security/encryption types.
    """
    findings: List[dict] = []
    # Map non-hidden SSID -> {signature: set(bssids)}
    ssid_profiles: Dict[str, Dict[str, List[str]]] = {}

    for net in networks or []:
        if not isinstance(net, dict):
            continue
        ssid = _extract_ssid(net)
        bssid = _extract_bssid(net)
        auth, enc = _extract_auth_enc(net)
        sig = _security_signature(auth, enc)

        weak = _classify_weak_security(auth, enc)
        if weak is not None:
            label, severity, reason = weak
            findings.append({
                "issue_type": "weak_security",
                "severity": severity,
                "ssid": ssid or "(hidden network)",
                "bssid": bssid,
                "security": label,
                "security_detail": sig,
                "reason": reason,
            })

        if ssid.lower() not in _HIDDEN_SSIDS:
            profiles = ssid_profiles.setdefault(ssid, {})
            bssid_list = profiles.setdefault(sig, [])
            if bssid and bssid not in bssid_list:
                bssid_list.append(bssid)
            elif not bssid:
                bssid_list.append("(unknown)")

    for ssid, profiles in ssid_profiles.items():
        if len(profiles) > 1:
            all_bssids = [b for blist in profiles.values() for b in blist]
            sigs = sorted(profiles.keys())
            findings.append({
                "issue_type": "evil_twin",
                "severity": "critical",
                "ssid": ssid,
                "bssid": ", ".join(all_bssids),
                "bssids": all_bssids,
                "security": " vs ".join(sigs),
                "security_types": sigs,
                "reason": (
                    f"SSID '{ssid}' is broadcast with conflicting security types "
                    f"({', '.join(sigs)}) across BSSIDs — possible Evil Twin or rogue AP."
                ),
            })

    return findings


# ── 3. Gaming Anti-Stutter Toggle (WLAN AutoConfig Background Scan) ─────────

def set_wifi_background_scan(interface_name: str, enable: bool) -> Tuple[bool, str]:
    """Enable or disable Windows WLAN AutoConfig background scanning on an interface.

    Disabling background scanning (``enable=False``) prevents periodic lag spikes
    in online games while staying connected to the current AP. Uses:
    ``netsh wlan set autoconfig enabled=yes|no interface="<interface_name>"``
    """
    iface = (interface_name or "").strip()
    if not iface:
        return False, "Interface name must not be empty."
    if any(ch in iface for ch in ('"', "\r", "\n", "\x00")):
        return False, f"Invalid characters in interface name: {iface!r}"

    state = "yes" if enable else "no"
    cmd = [
        "netsh", "wlan", "set", "autoconfig",
        f"enabled={state}",
        f"interface={iface}",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("netsh wlan set autoconfig failed: %s", exc)
        return False, f"Failed to run netsh: {exc}"

    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    lowered = output.lower()

    if proc.returncode != 0 or any(p in lowered for p in _NETSH_REFUSAL_PHRASES):
        msg = output or f"netsh exited with code {proc.returncode}."
        return False, msg

    action = "enabled" if enable else "disabled"
    return True, output or f"WLAN AutoConfig background scanning {action} on '{iface}'."
