"""Qt-free Hosts Pro & Blocklist Manager engine for standalone Windows clients.

Provides:
- Curated ad/malware/tracker blocklist source definitions
- Hosts-format and plain-domain blocklist parsing with whitelist filtering
- Windows Dnscache-optimized multi-domain-per-line block formatting with section markers
- Non-destructive merge/remove into an existing hosts file
- High-value domain hijack detection (non-loopback / non-zero redirections)
- Duplicate, conflict, and invalid-line detection
- Named hosts profile save/list/load and unified diff generation
- Bulk loopback target conversion (127.0.0.1 <-> 0.0.0.0) preserving localhost
"""
from __future__ import annotations

import difflib
import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple, Union


# ---------------------------------------------------------------------------
# Curated blocklist sources
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BlocklistSource:
    id: str
    name: str
    url: str
    description: str


BLOCKLIST_SOURCES: List[BlocklistSource] = [
    BlocklistSource(
        id="stevenblack_unified",
        name="StevenBlack Unified",
        url="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        description="Unified adware and malware hosts list combining multiple curated sources.",
    ),
    BlocklistSource(
        id="oisd_small",
        name="OISD Small",
        url="https://small.oisd.nl/domainswild2",
        description="Compact, low-false-positive blocklist focused on ads and trackers.",
    ),
    BlocklistSource(
        id="hagezi_light",
        name="HaGeZi Light",
        url="https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/light.txt",
        description="Light protection against ads, tracking, metrics, and badware with minimal breakage.",
    ),
    BlocklistSource(
        id="adaway",
        name="AdAway",
        url="https://adaway.org/hosts.txt",
        description="Lightweight curated hosts list targeting common advertising domains.",
    ),
]


# ---------------------------------------------------------------------------
# Constants & validation helpers
# ---------------------------------------------------------------------------

DEFAULT_SECTION_TAG = "WinClientTool-Blocklist"

_LOCAL_HOSTNAMES: Set[str] = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
}

HIGH_VALUE_DOMAINS: Tuple[str, ...] = (
    "microsoft.com",
    "windowsupdate.com",
    "google.com",
    "cloudflare.com",
    "virustotal.com",
    "bitdefender.com",
    "malwarebytes.com",
    "kaspersky.com",
    "github.com",
    "steamcommunity.com",
)

# DNS label: 1..63 chars, alphanumeric/hyphen/underscore (no leading/trailing hyphen)
_HOSTNAME_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)$")
# Stricter domain label for blocklist domains (no underscores in standard public hostnames)
_DOMAIN_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
# Safe profile name characters
_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$")


def _parse_ip(token: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    """Parse an IPv4/IPv6 token (stripping optional brackets or IPv6 scope ID)."""
    cleaned = token.strip()
    if not cleaned:
        return None
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _is_valid_hostname(name: str) -> bool:
    """Validate a hosts-file hostname (allows single-label local names like 'localhost')."""
    n = name.strip().rstrip(".")
    if not n or len(n) > 253:
        return False
    return all(_HOSTNAME_LABEL_RE.match(label) for label in n.split("."))


def _is_valid_blocklist_domain(token: str) -> bool:
    """Validate a public FQDN suitable for a hosts blocklist."""
    d = token.strip().lower().rstrip(".")
    if not d or len(d) > 253 or "." not in d:
        return False
    if d in _LOCAL_HOSTNAMES:
        return False
    if _parse_ip(d) is not None:
        return False
    labels = d.split(".")
    # TLD must not be all-numeric (prevents malformed IPv4-like strings)
    if labels[-1].isdigit():
        return False
    return all(_DOMAIN_LABEL_RE.match(label) for label in labels)


def _detect_eol(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


# ---------------------------------------------------------------------------
# Blocklist parsing & optimized formatting
# ---------------------------------------------------------------------------

def parse_blocklist_domains(
    text: str,
    whitelist: Optional[Iterable[str]] = None,
) -> List[str]:
    """Extract unique valid domains from hosts-format or domain-list text.

    - Supports standard hosts lines (`0.0.0.0 a.com b.com`, `127.0.0.1 a.com`)
      and plain domain-list lines (`a.com`, `*.a.com`).
    - Strips comments, blank lines, invalid tokens, IPs, and localhost entries.
    - Excludes any domain present in `whitelist` (case-insensitive).
    - Preserves first-seen order.
    """
    normalized_whitelist: Set[str] = set()
    if whitelist:
        for item in whitelist:
            cleaned = str(item).strip().lower().rstrip(".")
            if cleaned:
                normalized_whitelist.add(cleaned)

    seen: Set[str] = set()
    result: List[str] = []

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        tokens = line.split()
        if not tokens:
            continue

        if len(tokens) >= 2 and _parse_ip(tokens[0]) is not None:
            candidates = tokens[1:]
        elif len(tokens) == 1:
            tok = tokens[0]
            if tok.startswith("*."):
                tok = tok[2:]
            candidates = [tok]
        else:
            # Multi-token line not starting with a valid IP (prose / unsupported syntax)
            continue

        for raw_dom in candidates:
            dom = raw_dom.strip().lower().rstrip(".")
            if not _is_valid_blocklist_domain(dom):
                continue
            if dom in normalized_whitelist or dom in seen:
                continue
            seen.add(dom)
            result.append(dom)

    return result


def format_optimized_hosts_block(
    domains: List[str],
    target_ip: str = "0.0.0.0",
    per_line: int = 9,
    include_ipv6: bool = False,
    section_tag: str = DEFAULT_SECTION_TAG,
) -> str:
    """Format domains into a Windows Dnscache-optimized hosts block.

    Packs up to `per_line` domains per line (Windows supports up to 9 per line)
    wrapped in `# BEGIN <section_tag>` / `# END <section_tag>` markers so the
    section can be cleanly updated or removed without touching user custom rules.
    """
    if _parse_ip(target_ip) is None:
        raise ValueError(f"Invalid target_ip: {target_ip!r}")
    chunk_size = max(1, int(per_line))
    tag = section_tag.strip() or DEFAULT_SECTION_TAG
    ipv6_ip = "::1" if target_ip.strip() == "127.0.0.1" else "::"

    cleaned_domains: List[str] = []
    seen: Set[str] = set()
    for d in domains:
        dom = d.strip().lower().rstrip(".")
        if dom and dom not in seen:
            seen.add(dom)
            cleaned_domains.append(dom)

    lines: List[str] = [f"# BEGIN {tag}"]
    for i in range(0, len(cleaned_domains), chunk_size):
        chunk = cleaned_domains[i : i + chunk_size]
        joined = " ".join(chunk)
        lines.append(f"{target_ip} {joined}")
        if include_ipv6:
            lines.append(f"{ipv6_ip} {joined}")
    lines.append(f"# END {tag}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Non-destructive section merge & removal
# ---------------------------------------------------------------------------

def _section_markers(section_tag: str) -> Tuple[str, str]:
    tag = section_tag.strip() or DEFAULT_SECTION_TAG
    return f"# BEGIN {tag}", f"# END {tag}"


def remove_blocklist_section(
    existing_hosts: str,
    section_tag: str = DEFAULT_SECTION_TAG,
) -> str:
    """Remove the `# BEGIN <section_tag>` .. `# END <section_tag>` block cleanly."""
    if not existing_hosts:
        return existing_hosts

    eol = _detect_eol(existing_hosts)
    had_trailing_eol = existing_hosts.endswith(("\n", "\r"))
    begin_marker, end_marker = _section_markers(section_tag)

    lines = existing_hosts.splitlines()
    out: List[str] = []
    in_section = False
    found_any = False

    for line in lines:
        stripped = line.strip()
        if not in_section and stripped == begin_marker:
            in_section = True
            found_any = True
            continue
        if in_section:
            if stripped == end_marker:
                in_section = False
            continue
        out.append(line)

    if not found_any:
        return existing_hosts

    # Trim extra blank lines at the end introduced by removing a trailing block
    while out and not out[-1].strip():
        out.pop()

    if not out:
        return ""

    result = eol.join(out)
    if had_trailing_eol:
        result += eol
    return result


def merge_blocklist_into_hosts(
    existing_hosts: str,
    block_section: str,
    section_tag: str = DEFAULT_SECTION_TAG,
) -> str:
    """Replace an existing tagged blocklist section in place or append it."""
    eol = _detect_eol(existing_hosts) if existing_hosts else "\n"
    normalized_block_lines = block_section.splitlines() if block_section else []

    if not normalized_block_lines:
        return remove_blocklist_section(existing_hosts, section_tag=section_tag)

    begin_marker, end_marker = _section_markers(section_tag)

    if not existing_hosts or not existing_hosts.strip():
        return eol.join(normalized_block_lines) + eol

    lines = existing_hosts.splitlines()
    out: List[str] = []
    in_section = False
    replaced = False

    for line in lines:
        stripped = line.strip()
        if not in_section and stripped == begin_marker:
            in_section = True
            if not replaced:
                out.extend(normalized_block_lines)
                replaced = True
            continue
        if in_section:
            if stripped == end_marker:
                in_section = False
            continue
        out.append(line)

    if not replaced:
        # Append with a clean single blank line separator if existing content doesn't end with one
        if out and out[-1].strip():
            out.append("")
        out.extend(normalized_block_lines)

    return eol.join(out) + eol


# ---------------------------------------------------------------------------
# Security & integrity diagnostics
# ---------------------------------------------------------------------------

def detect_hosts_hijacks(hosts_text: str) -> List[dict]:
    """Flag active entries mapping high-value domains to non-loopback/non-zero IPs."""
    findings: List[dict] = []

    for line_no, raw_line in enumerate(hosts_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        main = stripped.split("#", 1)[0].strip()
        parts = main.split()
        if len(parts) < 2:
            continue

        ip_obj = _parse_ip(parts[0])
        if ip_obj is None:
            continue

        # Loopback (127.0.0.0/8, ::1) and unspecified (0.0.0.0, ::) are local sinks
        if ip_obj.is_loopback or ip_obj.is_unspecified:
            continue

        for host in parts[1:]:
            dom = host.strip().lower().rstrip(".")
            if not dom:
                continue
            for hv in HIGH_VALUE_DOMAINS:
                if dom == hv or dom.endswith("." + hv):
                    findings.append(
                        {
                            "line": line_no,
                            "ip": parts[0],
                            "domain": dom,
                            "matched_root": hv,
                            "reason": (
                                f"High-value domain '{dom}' is redirected to "
                                f"non-loopback IP {parts[0]}"
                            ),
                        }
                    )
                    break

    return findings


def detect_duplicates_and_conflicts(hosts_text: str) -> dict:
    """Inspect active hosts entries for duplicates, IP conflicts, and invalid lines.

    Returns:
        {
            "duplicates": [{"domain": str, "ip": str, "lines": [int, ...]}, ...],
            "conflicts": [{"domain": str, "ips": [str, ...], "lines": [int, ...]}, ...],
            "invalid_lines": [{"line": int, "raw": str, "reason": str}, ...],
        }
    """
    invalid_lines: List[dict] = []
    # Map (domain, ip_version) -> list of (line_no, raw_ip, canonical_ip)
    occurrences: Dict[Tuple[str, int], List[Tuple[int, str, str]]] = {}

    for line_no, raw_line in enumerate(hosts_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        main = stripped.split("#", 1)[0].strip()
        if not main:
            continue
        parts = main.split()

        if len(parts) < 2:
            invalid_lines.append(
                {
                    "line": line_no,
                    "raw": raw_line,
                    "reason": "Missing hostname or IP address",
                }
            )
            continue

        ip_obj = _parse_ip(parts[0])
        if ip_obj is None:
            invalid_lines.append(
                {
                    "line": line_no,
                    "raw": raw_line,
                    "reason": f"Invalid IP address: {parts[0]}",
                }
            )
            continue

        bad_hosts = [h for h in parts[1:] if not _is_valid_hostname(h)]
        if bad_hosts:
            invalid_lines.append(
                {
                    "line": line_no,
                    "raw": raw_line,
                    "reason": f"Invalid hostname(s): {', '.join(bad_hosts)}",
                }
            )
            continue

        canonical_ip = str(ip_obj)
        for host in parts[1:]:
            dom = host.strip().lower().rstrip(".")
            key = (dom, ip_obj.version)
            occurrences.setdefault(key, []).append((line_no, parts[0], canonical_ip))

    duplicates: List[dict] = []
    conflicts: List[dict] = []

    for (dom, _version), entries in occurrences.items():
        if len(entries) < 2:
            continue

        by_ip: Dict[str, List[int]] = {}
        raw_ip_for_canonical: Dict[str, str] = {}
        for line_no, raw_ip, canonical_ip in entries:
            by_ip.setdefault(canonical_ip, []).append(line_no)
            raw_ip_for_canonical.setdefault(canonical_ip, raw_ip)

        if len(by_ip) > 1:
            conflicts.append(
                {
                    "domain": dom,
                    "ips": [raw_ip_for_canonical[c] for c in by_ip],
                    "lines": [line_no for line_no, _, _ in entries],
                }
            )

        for canonical_ip, line_nums in by_ip.items():
            if len(line_nums) > 1:
                duplicates.append(
                    {
                        "domain": dom,
                        "ip": raw_ip_for_canonical[canonical_ip],
                        "lines": line_nums,
                    }
                )

    return {
        "duplicates": duplicates,
        "conflicts": conflicts,
        "invalid_lines": invalid_lines,
    }


# ---------------------------------------------------------------------------
# Profiles & unified diff
# ---------------------------------------------------------------------------

def _default_profiles_dir() -> Path:
    appdata = os.environ.get("APPDATA") or os.path.expanduser("~")
    return Path(appdata) / "WindowsTweaker" / "hosts_profiles"


def _resolve_profiles_dir(profiles_dir: Optional[Union[str, os.PathLike]] = None) -> Path:
    if profiles_dir is None:
        return _default_profiles_dir()
    return Path(profiles_dir)


def _validate_profile_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned or ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise ValueError(f"Invalid profile name: {name!r}")
    if not _PROFILE_NAME_RE.match(cleaned):
        raise ValueError(f"Invalid profile name: {name!r}")
    return cleaned


def save_hosts_profile(
    name: str,
    hosts_text: str,
    profiles_dir: Optional[Union[str, os.PathLike]] = None,
) -> str:
    """Save a named hosts snapshot and return its absolute file path."""
    safe_name = _validate_profile_name(name)
    base_dir = _resolve_profiles_dir(profiles_dir)
    base_dir.mkdir(parents=True, exist_ok=True)
    target = base_dir / f"{safe_name}.hosts"
    target.write_text(hosts_text, encoding="utf-8")
    return str(target.resolve())


def list_hosts_profiles(
    profiles_dir: Optional[Union[str, os.PathLike]] = None,
) -> List[str]:
    """Return sorted names of saved hosts profiles."""
    base_dir = _resolve_profiles_dir(profiles_dir)
    if not base_dir.is_dir():
        return []
    return sorted(
        p.stem for p in base_dir.iterdir() if p.is_file() and p.suffix == ".hosts"
    )


def load_hosts_profile(
    name: str,
    profiles_dir: Optional[Union[str, os.PathLike]] = None,
) -> str:
    """Load and return the text of a saved hosts profile."""
    safe_name = _validate_profile_name(name)
    base_dir = _resolve_profiles_dir(profiles_dir)
    target = base_dir / f"{safe_name}.hosts"
    if not target.is_file():
        raise FileNotFoundError(f"Hosts profile not found: {safe_name}")
    return target.read_text(encoding="utf-8")


def diff_hosts_text(before: str, after: str) -> str:
    """Return a unified diff between two hosts file strings."""
    if before == after:
        return ""
    diff_lines = difflib.unified_diff(
        before.splitlines(),
        after.splitlines(),
        fromfile="before",
        tofile="after",
        lineterm="",
    )
    return "\n".join(diff_lines)


# ---------------------------------------------------------------------------
# Bulk loopback target conversion
# ---------------------------------------------------------------------------

def convert_loopback_target(hosts_text: str, to_ip: str = "0.0.0.0") -> str:
    """Bulk-convert 127.0.0.1 <-> 0.0.0.0 for non-localhost active entries.

    Preserves comments, blank lines, localhost entries, other IP mappings,
    and original line endings.
    """
    target = to_ip.strip()
    if target not in ("0.0.0.0", "127.0.0.1"):
        raise ValueError("to_ip must be '0.0.0.0' or '127.0.0.1'")
    source = "127.0.0.1" if target == "0.0.0.0" else "0.0.0.0"

    if not hosts_text:
        return hosts_text

    eol = _detect_eol(hosts_text)
    had_trailing_eol = hosts_text.endswith(("\n", "\r"))
    out_lines: List[str] = []

    for raw_line in hosts_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(raw_line)
            continue

        main, sep, comment = raw_line.partition("#")
        parts = main.split()
        if len(parts) < 2 or parts[0] != source:
            out_lines.append(raw_line)
            continue

        hostnames = [h.lower().rstrip(".") for h in parts[1:]]
        if any(h in _LOCAL_HOSTNAMES for h in hostnames):
            out_lines.append(raw_line)
            continue

        # Replace only the leading IP token while preserving leading whitespace and inline comments
        converted_main = re.sub(
            r"^(\s*)" + re.escape(source) + r"(?=\s)",
            r"\g<1>" + target,
            main,
            count=1,
        )
        out_lines.append(f"{converted_main}{sep}{comment}")

    result = eol.join(out_lines)
    if had_trailing_eol:
        result += eol
    return result
