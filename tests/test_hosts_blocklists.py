"""Unit tests for the Qt-free Hosts Pro & Blocklist Manager engine."""
from __future__ import annotations

from pathlib import Path

import pytest

from modules.hosts_editor import hosts_blocklists as hb


# ---------------------------------------------------------------------------
# Compliance & curated sources
# ---------------------------------------------------------------------------

def test_engine_is_qt_com_and_addtype_free():
    source_path = Path(hb.__file__)
    code = source_path.read_text(encoding="utf-8")
    assert "PyQt6" not in code
    assert "pythoncom" not in code
    assert "Add-Type" not in code


def test_blocklist_sources_curated_entries():
    ids = {s.id for s in hb.BLOCKLIST_SOURCES}
    names = {s.name.lower() for s in hb.BLOCKLIST_SOURCES}
    assert len(ids) == len(hb.BLOCKLIST_SOURCES)
    assert len(hb.BLOCKLIST_SOURCES) >= 4
    assert any("stevenblack" in n for n in names)
    assert any("oisd" in n for n in names)
    assert any("hagezi" in n for n in names)
    assert any("adaway" in n for n in names)
    for src in hb.BLOCKLIST_SOURCES:
        assert isinstance(src, hb.BlocklistSource)
        assert src.id and src.name and src.description
        assert src.url.startswith("https://")


# ---------------------------------------------------------------------------
# parse_blocklist_domains
# ---------------------------------------------------------------------------

def test_parse_blocklist_domains_hosts_and_plain_formats():
    raw = """
    # Header comment
    127.0.0.1 localhost
    127.0.0.1 localhost.localdomain local
    ::1 ip6-localhost ip6-loopback
    255.255.255.255 broadcasthost

    0.0.0.0 ads.example.com tracker.example.com # inline comment
    127.0.0.1 Metrics.Example.ORG.
    plain-domain.net
    *.wildcard.test
    0.0.0.0 ads.example.com
    0.0.0.0 192.168.1.1
    0.0.0.0 singlelabel
    not an ip followed by words
    bad_domain!.com
    """
    domains = hb.parse_blocklist_domains(raw)
    assert domains == [
        "ads.example.com",
        "tracker.example.com",
        "metrics.example.org",
        "plain-domain.net",
        "wildcard.test",
    ]


def test_parse_blocklist_domains_respects_whitelist():
    raw = """
    0.0.0.0 keep-me.com
    0.0.0.0 block-me.com
    ALSO-KEEP.NET
    """
    domains = hb.parse_blocklist_domains(
        raw, whitelist={"Keep-Me.com", "also-keep.net."}
    )
    assert domains == ["block-me.com"]


# ---------------------------------------------------------------------------
# format_optimized_hosts_block
# ---------------------------------------------------------------------------

def test_format_optimized_hosts_block_packs_nine_per_line():
    domains = [f"d{i}.example.com" for i in range(1, 21)]
    block = hb.format_optimized_hosts_block(domains)
    lines = block.splitlines()

    assert lines[0] == "# BEGIN WinClientTool-Blocklist"
    assert lines[-1] == "# END WinClientTool-Blocklist"

    body = lines[1:-1]
    assert len(body) == 3  # 9 + 9 + 2
    assert body[0].startswith("0.0.0.0 ")
    assert len(body[0].split()) == 10  # IP + 9 domains
    assert len(body[1].split()) == 10  # IP + 9 domains
    assert len(body[2].split()) == 3   # IP + 2 domains


def test_format_optimized_hosts_block_ipv6_and_custom_tag():
    domains = ["a.com", "b.com", "c.com"]
    block = hb.format_optimized_hosts_block(
        domains,
        target_ip="127.0.0.1",
        per_line=2,
        include_ipv6=True,
        section_tag="Custom-List",
    )
    lines = block.splitlines()
    assert lines == [
        "# BEGIN Custom-List",
        "127.0.0.1 a.com b.com",
        "::1 a.com b.com",
        "127.0.0.1 c.com",
        "::1 c.com",
        "# END Custom-List",
    ]


def test_format_optimized_hosts_block_empty_and_invalid_ip():
    empty_block = hb.format_optimized_hosts_block([])
    assert empty_block == "# BEGIN WinClientTool-Blocklist\n# END WinClientTool-Blocklist"

    with pytest.raises(ValueError):
        hb.format_optimized_hosts_block(["a.com"], target_ip="not-an-ip")


# ---------------------------------------------------------------------------
# merge_blocklist_into_hosts & remove_blocklist_section
# ---------------------------------------------------------------------------

def test_merge_and_remove_preserves_user_rules():
    existing = (
        "# User header\n"
        "127.0.0.1 localhost\n"
        "192.168.1.50 nas.local # custom rule\n"
    )
    block_v1 = hb.format_optimized_hosts_block(["ad1.com", "ad2.com"])
    merged_v1 = hb.merge_blocklist_into_hosts(existing, block_v1)

    assert "192.168.1.50 nas.local # custom rule" in merged_v1
    assert "# BEGIN WinClientTool-Blocklist" in merged_v1
    assert "0.0.0.0 ad1.com ad2.com" in merged_v1

    # Add a trailing user rule AFTER the blocklist section
    with_trailing = merged_v1 + "\n10.0.0.5 dev.local\n"

    # Update the blocklist in-place: both leading and trailing custom rules must survive
    block_v2 = hb.format_optimized_hosts_block(["ad3.com"])
    merged_v2 = hb.merge_blocklist_into_hosts(with_trailing, block_v2)

    assert "192.168.1.50 nas.local # custom rule" in merged_v2
    assert "10.0.0.5 dev.local" in merged_v2
    assert "ad1.com" not in merged_v2
    assert "0.0.0.0 ad3.com" in merged_v2
    assert merged_v2.count("# BEGIN WinClientTool-Blocklist") == 1

    # Remove the section cleanly
    removed = hb.remove_blocklist_section(merged_v2)
    assert "# BEGIN WinClientTool-Blocklist" not in removed
    assert "ad3.com" not in removed
    assert "192.168.1.50 nas.local # custom rule" in removed
    assert "10.0.0.5 dev.local" in removed


def test_merge_into_empty_and_remove_nonexistent():
    block = hb.format_optimized_hosts_block(["a.com"])
    assert hb.merge_blocklist_into_hosts("", block) == block + "\n"

    untouched = "127.0.0.1 localhost\r\n"
    assert hb.remove_blocklist_section(untouched) == untouched


def test_merge_preserves_crlf_and_tag_isolation():
    existing = "127.0.0.1 localhost\r\n"
    block_a = hb.format_optimized_hosts_block(["a.com"], section_tag="List-A")
    block_b = hb.format_optimized_hosts_block(["b.com"], section_tag="List-B")

    res = hb.merge_blocklist_into_hosts(existing, block_a, section_tag="List-A")
    res = hb.merge_blocklist_into_hosts(res, block_b, section_tag="List-B")
    assert "\r\n" in res
    assert "a.com" in res and "b.com" in res

    only_b = hb.remove_blocklist_section(res, section_tag="List-A")
    assert "a.com" not in only_b
    assert "b.com" in only_b


# ---------------------------------------------------------------------------
# detect_hosts_hijacks
# ---------------------------------------------------------------------------

def test_detect_hosts_hijacks_flags_external_redirections_only():
    hosts = "\n".join(
        [
            "# 185.10.10.10 google.com  # commented out, ignore",
            "127.0.0.1 localhost",
            "0.0.0.0 telemetry.microsoft.com",          # local sink -> not a hijack
            "127.0.0.1 windowsupdate.com",              # loopback -> not a hijack
            "::1 github.com",                           # IPv6 loopback -> not a hijack
            ":: cloudflare.com",                        # IPv6 unspecified -> not a hijack
            "203.0.113.50 microsoft.com",               # HIJACK
            "198.51.100.7 download.windowsupdate.com",  # HIJACK (subdomain)
            "192.0.2.99 www.google.com",                # HIJACK (subdomain)
            "10.10.10.10 virustotal.com",               # HIJACK
            "192.168.1.99 bitdefender.com",             # HIJACK
            "2001:db8::1 malwarebytes.com",             # HIJACK (IPv6 external)
            "185.199.108.153 kaspersky.com",            # HIJACK
            "45.33.32.156 api.github.com",              # HIJACK (subdomain)
            "93.184.216.34 steamcommunity.com",         # HIJACK
            "93.184.216.34 cloudflare.com",             # HIJACK
            "93.184.216.34 notgoogle.com",              # NOT a high-value domain
        ]
    )
    findings = hb.detect_hosts_hijacks(hosts)
    flagged_domains = [f["domain"] for f in findings]
    assert flagged_domains == [
        "microsoft.com",
        "download.windowsupdate.com",
        "www.google.com",
        "virustotal.com",
        "bitdefender.com",
        "malwarebytes.com",
        "kaspersky.com",
        "api.github.com",
        "steamcommunity.com",
        "cloudflare.com",
    ]
    assert all("line" in f and "ip" in f and "reason" in f for f in findings)
    assert findings[1]["matched_root"] == "windowsupdate.com"


# ---------------------------------------------------------------------------
# detect_duplicates_and_conflicts
# ---------------------------------------------------------------------------

def test_detect_duplicates_conflicts_and_invalid_lines():
    hosts = "\n".join(
        [
            "# Comment line",
            "127.0.0.1 localhost",
            "::1 localhost",                       # IPv4 + IPv6 pair -> NOT a conflict
            "0.0.0.0 ads.test",
            ":: ads.test",                         # IPv4 + IPv6 sink -> NOT a conflict
            "0.0.0.0 dup.test",
            "0.0.0.0 dup.test",                    # duplicate (lines 6, 7)
            "127.0.0.1 conflict.test",
            "192.168.1.20 conflict.test",          # conflict (lines 8, 9)
            "999.999.999.999 badip.test",          # invalid IP (line 10)
            "127.0.0.1",                           # missing hostname (line 11)
            "127.0.0.1 bad!host",                  # invalid hostname (line 12)
        ]
    )
    report = hb.detect_duplicates_and_conflicts(hosts)

    assert len(report["duplicates"]) == 1
    assert report["duplicates"][0]["domain"] == "dup.test"
    assert report["duplicates"][0]["lines"] == [6, 7]

    assert len(report["conflicts"]) == 1
    assert report["conflicts"][0]["domain"] == "conflict.test"
    assert set(report["conflicts"][0]["ips"]) == {"127.0.0.1", "192.168.1.20"}
    assert report["conflicts"][0]["lines"] == [8, 9]

    assert [item["line"] for item in report["invalid_lines"]] == [10, 11, 12]


# ---------------------------------------------------------------------------
# Profiles & unified diff
# ---------------------------------------------------------------------------

def test_profiles_save_list_load_and_validation(tmp_path: Path):
    profiles_dir = tmp_path / "profiles"
    assert hb.list_hosts_profiles(profiles_dir) == []

    p1 = hb.save_hosts_profile("gaming", "0.0.0.0 ads.test\n", profiles_dir=profiles_dir)
    p2 = hb.save_hosts_profile("default", "127.0.0.1 localhost\n", profiles_dir=profiles_dir)

    assert Path(p1).is_file()
    assert Path(p2).is_file()
    assert hb.list_hosts_profiles(profiles_dir) == ["default", "gaming"]
    assert hb.load_hosts_profile("gaming", profiles_dir=profiles_dir) == "0.0.0.0 ads.test\n"

    with pytest.raises(FileNotFoundError):
        hb.load_hosts_profile("missing", profiles_dir=profiles_dir)

    for bad_name in ("", "   ", "../escape", "sub/dir", "a\\b"):
        with pytest.raises(ValueError):
            hb.save_hosts_profile(bad_name, "x", profiles_dir=profiles_dir)


def test_diff_hosts_text():
    before = "127.0.0.1 localhost\n0.0.0.0 old.test\n"
    after = "127.0.0.1 localhost\n0.0.0.0 new.test\n"

    assert hb.diff_hosts_text(before, before) == ""
    diff = hb.diff_hosts_text(before, after)
    assert "--- before" in diff
    assert "+++ after" in diff
    assert "-0.0.0.0 old.test" in diff
    assert "+0.0.0.0 new.test" in diff


# ---------------------------------------------------------------------------
# convert_loopback_target
# ---------------------------------------------------------------------------

def test_convert_loopback_target_both_directions_preserves_localhost():
    hosts = (
        "# Header\n"
        "127.0.0.1 localhost\n"
        "127.0.0.1 localhost.localdomain\n"
        "127.0.0.1 ads.example.com # inline\n"
        "  127.0.0.1 tracker.example.com\n"
        "192.168.1.10 printer.local\n"
        "# 127.0.0.1 commented.example.com\n"
    )
    to_zero = hb.convert_loopback_target(hosts, to_ip="0.0.0.0")
    assert "127.0.0.1 localhost\n" in to_zero
    assert "127.0.0.1 localhost.localdomain\n" in to_zero
    assert "0.0.0.0 ads.example.com # inline\n" in to_zero
    assert "  0.0.0.0 tracker.example.com\n" in to_zero
    assert "192.168.1.10 printer.local\n" in to_zero
    assert "# 127.0.0.1 commented.example.com\n" in to_zero

    back_to_loopback = hb.convert_loopback_target(to_zero, to_ip="127.0.0.1")
    assert back_to_loopback == hosts


def test_convert_loopback_target_invalid_ip():
    with pytest.raises(ValueError):
        hb.convert_loopback_target("127.0.0.1 a.com", to_ip="1.2.3.4")
