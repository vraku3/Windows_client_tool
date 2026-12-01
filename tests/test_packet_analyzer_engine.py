"""Comprehensive headless unit tests for Packet Analyzer's Qt-free engine."""
from __future__ import annotations

import json
import pytest

from modules.packet_analyzer.analysis.expert import analyze_store
from modules.packet_analyzer.analysis.stats import (
    compute_conversations,
    compute_endpoints,
    compute_flow_sequence,
    compute_io_buckets,
    compute_protocol_hierarchy,
    compute_service_response_times,
)
from modules.packet_analyzer.analysis.streams import build_streams, extract_http_objects
from modules.packet_analyzer.capture.pcap_io import (
    read_capture_bytes,
    read_capture_file,
    write_pcap_file,
    write_pcapng_bytes,
)
from modules.packet_analyzer.dissect.plain_english import explain_packet
from modules.packet_analyzer.dissect.registry import deep_dissect, fast_dissect
from modules.packet_analyzer.examples.generator import SAMPLE_TRACES
from modules.packet_analyzer.export.exporters import (
    export_csv,
    export_http_object,
    export_json,
    export_pcap,
    export_pcapng,
    export_stream_text,
    export_text,
    format_packet_for_llm,
)
from modules.packet_analyzer.filters.catalog import COMMON_TRACE_PRESETS, FILTER_FIELDS, SHORTCUT_MACROS
from modules.packet_analyzer.filters.engine import compile_filter, validate_filter
from modules.packet_analyzer.store.packet_store import PacketStore


def _load_sample(sample_id: str) -> tuple[PacketStore, list]:
    spec = next(s for s in SAMPLE_TRACES if s.id == sample_id)
    store = PacketStore()
    store.set_deep_dissector(deep_dissect)
    raws = spec.builder()
    store.append_batch([fast_dissect(r) for r in raws])
    findings = analyze_store(store)
    return store, findings


def test_all_sample_traces_dissect_and_explain_cleanly():
    assert len(SAMPLE_TRACES) >= 7
    for spec in SAMPLE_TRACES:
        store, findings = _load_sample(spec.id)
        assert len(store) > 0, f"Empty sample: {spec.id}"
        if spec.id != "vpn_stun_ntp":
            assert len(findings) > 0, f"Expected findings in {spec.id}"
        # Deep dissect and plain-English explain every packet
        for idx in range(len(store)):
            layers = store.get_layers(idx)
            assert len(layers) >= 2
            headline, detail = explain_packet(store.get_record(idx), resolver=store.resolver)
            assert headline and detail


def test_pcapng_and_pcap_round_trip_preserves_comments_and_pktmon_drops(tmp_path):
    store, _ = _load_sample("nas_smb")
    store.set_comment(0, "Investigating slow NAS mount")
    pcapng_path = tmp_path / "out.pcapng"
    pcap_path = tmp_path / "out.pcap"

    assert export_pcapng(pcapng_path, store) == len(store)
    assert export_pcap(pcap_path, store) == len(store)

    reloaded_ng = list(read_capture_file(pcapng_path))
    assert len(reloaded_ng) == len(store)
    assert reloaded_ng[0].comment == "Investigating slow NAS mount"
    assert any("WFP" in r.drop_reason for r in reloaded_ng)

    reloaded_pcap = list(read_capture_file(pcap_path))
    assert len(reloaded_pcap) == len(store)


def test_all_presets_and_shortcuts_compile_and_have_descriptions():
    store, _ = _load_sample("all_in_one")
    for field in FILTER_FIELDS:
        assert field.description.strip(), f"Missing description on field {field.name}"
    for sc in SHORTCUT_MACROS:
        assert sc.description.strip(), f"Missing description on shortcut {sc.name}"
        res = validate_filter(sc.name, len(sc.name), store)
        assert res.valid, f"Shortcut {sc.name} failed validation: {res.error_message}"
        assert res.canonical_hint, f"Shortcut {sc.name} missing canonical hint"
        compile_filter(sc.name).match_indices(store)
    for preset in COMMON_TRACE_PRESETS:
        assert preset.description.strip()
        res = validate_filter(preset.expression, len(preset.expression), store)
        assert res.valid, f"Preset {preset.name} failed: {res.error_message}"
        compile_filter(preset.expression).match_indices(store)


def test_filter_autocomplete_and_cidr_and_operators():
    store, _ = _load_sample("all_in_one")
    # Autocomplete on partial word
    v1 = validate_filter("dns.", 4, store)
    assert any(s.label == "dns.failed" for s in v1.suggestions)
    assert any(s.label == "dns.qry.name" for s in v1.suggestions)
    # Operator autocomplete after field + space
    v2 = validate_filter("http.response.code ", 19, store)
    assert any(s.kind == "Operator" and s.label == ">=" for s in v2.suggestions)
    # Live value autocomplete after operator
    v3 = validate_filter("ip.src == ", 10, store)
    assert any(s.kind == "Value" for s in v3.suggestions)
    # CIDR match
    cidr_matches = compile_filter("ip.addr == 192.168.1.0/24").match_indices(store)
    assert len(cidr_matches) > 20
    # Invalid filter caught cleanly
    bad = validate_filter("tcp.port == ")
    assert not bad.valid and bad.error_message


def test_filter_audit_regression_edge_cases():
    store, _ = _load_sample("all_in_one")
    # 1. Zero-valued numeric fields must match bare presence
    stream0_pkts = compile_filter("tcp.stream == 0").match_indices(store)
    all_tcp_stream = compile_filter("tcp.stream").match_indices(store)
    for idx in stream0_pkts:
        assert idx in all_tcp_stream
    # 2. Word-operator lookahead does not split domains starting with 'in.' or 'not-'
    assert validate_filter("dns.qry.name == in.example.com").valid
    assert validate_filter("dns.qry.name == not-found.local").valid
    # 3. Escaped backslashes in quoted strings
    assert validate_filter(r'frame.info matches "\\d+"').valid
    # 4. ip.addr does not match non-IP ARP frames
    arp_and_ip = compile_filter("arp && ip.addr != 1.1.1.1").match_indices(store)
    assert len(arp_and_ip) == 0
    # 5. Ignore & Time Reference toggles
    assert store.toggle_ignore(0) is True
    assert 0 in store.ignored
    assert store.toggle_time_ref(0) == 0
    assert store.toggle_time_ref(0) is None


def test_expert_detectors_cover_all_key_network_and_windows_findings():
    store, findings = _load_sample("all_in_one")
    ids = {f.finding_id for f in findings}
    expected = {
        "pktmon.wfp_drop",
        "arp.duplicate_ip",
        "icmp.frag_needed",
        "icmp.unreachable",
        "tls.fatal_alert",
        "tcp.rst",
        "rdp.rst",
        "dns.nxdomain",
        "dns.servfail",
        "dns.timeout",
        "dns.slow",
        "http.5xx",
        "http.4xx",
        "http.slow",
        "tcp.fast_retrans",
        "tcp.retrans",
        "tcp.zero_window",
        "udp.jitter",
        "smb.error",
        "smb.slow",
        "smb.v1",
        "dhcp.apipa",
        "windows.llmnr_nbns",
    }
    missing = expected - ids
    assert not missing, f"Missing expected findings: {missing}"
    for f in findings:
        assert f.what_happened and f.why_it_matters and f.how_to_fix
        assert len(f.packet_numbers) > 0
        # Every finding's 1-click filter must be valid
        assert validate_filter(f.filter_expr).valid


def test_streams_http_objects_stats_and_exporters(tmp_path):
    store, _ = _load_sample("all_in_one")
    streams = build_streams(store)
    assert len(streams) >= 10
    objs = extract_http_objects(store)
    assert len(objs) >= 2
    assert any("WinClientTool Sample Page" in o.body.decode("utf-8", errors="ignore") for o in objs)

    assert len(compute_protocol_hierarchy(store)) >= 8
    assert len(compute_conversations(store)) >= 10
    assert len(compute_endpoints(store)) >= 8
    assert len(compute_io_buckets(store)) >= 5
    assert len(compute_service_response_times(store)) >= 3
    assert len(compute_flow_sequence(store)) == len(store)

    csv_p = tmp_path / "pkts.csv"
    json_p = tmp_path / "pkts.json"
    txt_p = tmp_path / "pkts.txt"
    stream_p = tmp_path / "stream.txt"
    obj_p = tmp_path / "index.html"

    assert export_csv(csv_p, store) == len(store)
    assert export_json(json_p, store) == len(store)
    assert export_text(txt_p, store) == len(store)
    export_stream_text(stream_p, streams[0])
    export_http_object(obj_p, objs[0])

    parsed_json = json.loads(json_p.read_text(encoding="utf-8"))
    assert len(parsed_json) == len(store)
    assert stream_p.stat().st_size > 0
    assert obj_p.stat().st_size == objs[0].size


def test_format_packet_for_llm_includes_summary_layers_findings_and_hex():
    store, findings = _load_sample("tcp_loss")
    retrans_idx = next(i for i in range(len(store)) if store.expert_masks[i])
    md = format_packet_for_llm(store, retrans_idx, findings=findings)
    assert f"Frame #{retrans_idx + 1}" in md
    assert "## Plain-English Interpretation" in md
    assert "## Automated Findings Triggered on This Frame" in md
    assert "## Conversation Context (Surrounding Packets)" in md
    assert ">>> #" in md
    assert "Hardware (MAC / Vendor)" in md
    assert "Ports / Services" in md
    assert "## Decoded Protocol Layers & Fields" in md
    assert "## Raw Packet Bytes (Hex + ASCII)" in md
    assert "0000  " in md


def test_tcp_keepalive_and_pktmon_microsecond_duplicates_not_flagged_as_retrans():
    from modules.packet_analyzer.capture.base import RawPacket
    from modules.packet_analyzer.examples.generator import _tcp
    from modules.packet_analyzer.store.models import TCP_ACK, TCP_PSH

    store = PacketStore()
    t0 = 1733000000.0
    # 1. TCP Keep-Alive pair (1-byte 0x00, [ACK] only, 45s apart) + 3us PktMon duplicate
    ka_frame = _tcp("192.168.3.84", "23.212.59.154", 58631, 443, TCP_ACK, seq=1481264337, ack=146264063, win=253, payload=b"\x00")
    # 2. Normal PSH+ACK data frame logged twice 5us apart by PktMon stack layers
    data_frame = _tcp("192.168.3.84", "23.212.59.154", 58632, 443, TCP_PSH | TCP_ACK, seq=5000, ack=100, payload=b"HELLO_WORLD")
    raws = [
        RawPacket(t0, ka_frame, len(ka_frame), 1),
        RawPacket(t0 + 0.000003, ka_frame, len(ka_frame), 1),
        RawPacket(t0 + 45.001, ka_frame, len(ka_frame), 1),
        RawPacket(t0 + 1.0, data_frame, len(data_frame), 1),
        RawPacket(t0 + 1.000005, data_frame, len(data_frame), 1),
    ]
    store.append_batch([fast_dissect(r) for r in raws])
    findings = analyze_store(store)
    ids = {f.finding_id for f in findings}
    assert "tcp.retrans" not in ids
    assert "tcp.fast_retrans" not in ids


def test_icmp_embedded_packet_dedup_process_stats_and_llm_helpers():
    import struct
    from modules.packet_analyzer.analysis.stats import compute_process_stats
    from modules.packet_analyzer.capture.backends import deduplicate_pktmon_packets
    from modules.packet_analyzer.capture.base import RawPacket
    from modules.packet_analyzer.examples.generator import _icmp, _ipv4
    from modules.packet_analyzer.export.exporters import format_finding_for_llm, format_stream_for_llm

    # 1. Embedded UDP 54120 -> 443 inside ICMP Port Unreachable
    orig_udp = struct.pack("!HHHH", 54120, 443, 16, 0) + b"QUICDATA"
    orig_ip = _ipv4("192.168.3.84", "142.251.155.119", 17, orig_udp)
    icmp_raw = _icmp("142.251.155.119", "192.168.3.84", 3, 3, b"\x00\x00\x00\x00", orig_ip)
    res = fast_dissect(RawPacket(1.0, icmp_raw, len(icmp_raw), 1))
    assert "Original UDP 54120->443 to 142.251.155.119" in res.info
    assert res.app_meta["icmp.orig.dstport"] == 443

    # 2. PktMon deduplication
    p1 = RawPacket(10.0, icmp_raw, len(icmp_raw), 1)
    p2 = RawPacket(10.000003, icmp_raw, len(icmp_raw), 1)
    p3 = RawPacket(10.5, icmp_raw, len(icmp_raw), 1)
    deduped = deduplicate_pktmon_packets([p1, p2, p3])
    assert len(deduped) == 2

    # 3. Process stats + Finding & Stream LLM formatters
    store, findings = _load_sample("all_in_one")
    pstats = compute_process_stats(store)
    assert any(p.process_name == "chrome.exe" for p in pstats)
    f_md = format_finding_for_llm(findings[0], store)
    assert "## Sample Affected Packets" in f_md
    streams = build_streams(store)
    s_md = format_stream_for_llm(streams[0], store)
    assert "## Reassembled Conversation Turns" in s_md


def test_mega_upgrade_pack_cdn_owners_anonymize_html_report_and_size_buckets(tmp_path):
    from modules.packet_analyzer.analysis.stats import compute_packet_size_distribution
    from modules.packet_analyzer.export.exporters import (
        anonymize_llm_text,
        export_html_report,
        format_bytes_as_base64,
        format_bytes_as_c_array,
        format_bytes_as_python,
        format_capture_summary_for_llm,
    )
    from modules.packet_analyzer.store.resolvers import NameResolver

    # 1. Known CDN / Cloud IP owner tagging
    res = NameResolver()
    assert res.resolve_ip("142.251.155.119") == "Google / YouTube"
    assert res.resolve_ip("23.212.59.154") == "Akamai CDN"
    assert res.resolve_ip("104.18.22.10") == "Cloudflare CDN"

    # 2. Privacy scrub / anonymize for LLM
    raw_txt = "192.168.3.84 -> 192.168.3.149 MAC 9c:6b:00:95:79:e7\nAuthorization: Basic secret123"
    scrubbed = anonymize_llm_text(raw_txt)
    assert "192.168.3.84" not in scrubbed
    assert "LAN_HOST_1" in scrubbed
    assert "9c:6b:00:XX:XX:XX" in scrubbed
    assert "secret123" not in scrubbed

    # 3. Full Capture Summary for LLM + HTML Report + Packet Size Distribution + Dev Copy formats
    store, findings = _load_sample("all_in_one")
    summary = format_capture_summary_for_llm(store, findings, anonymize=True)
    assert "## Top Windows Processes by Bandwidth" in summary
    assert "192.168.1.10" not in summary

    html_p = tmp_path / "report.html"
    export_html_report(html_p, store, findings)
    html_txt = html_p.read_text(encoding="utf-8")
    assert "Packet Analyzer Diagnostic Report" in html_txt
    assert "Packet Size Distribution" in html_txt

    buckets = compute_packet_size_distribution(store)
    assert sum(b.packets for b in buckets) == len(store)

    sample_b = b"\xde\xad\xbe\xef"
    assert "\\xde\\xad" in format_bytes_as_python(sample_b)
    assert "0xde, 0xad" in format_bytes_as_c_array(sample_b)
    assert format_bytes_as_base64(sample_b) == "3q2+7w=="


def test_wave2_dissectors_security_detectors_and_cli_repro_tools(tmp_path):
    import gzip
    from modules.packet_analyzer.export.exporters import (
        export_all_http_objects,
        format_filtered_view_for_llm,
        format_packet_as_repro_command,
        pretty_format_http_payload,
    )

    # 1. VPN / STUN / NTP / IGMP sample
    store_vpn, _ = _load_sample("vpn_stun_ntp")
    protos = set(store_vpn.protocols)
    assert {"STUN", "WireGuard", "NTP", "IGMP"}.issubset(protos)
    assert any("203.0.113.88:55123" in info for info in store_vpn.infos)

    # 2. Security Audit sample: Port Scan + Legacy TLS 1.0 + Rogue DHCP Server
    store_sec, sec_findings = _load_sample("security_audit")
    sec_ids = {f.finding_id for f in sec_findings}
    assert any(fid.startswith("security.port_scan.") for fid in sec_ids)
    assert "security.tls_legacy" in sec_ids
    assert "dhcp.rogue_server" in sec_ids

    # 3. Pretty HTTP JSON + Gzip decompression
    gz = gzip.compress(b'{"ok":true,"count":3}')
    raw_http = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + gz
    pretty = pretty_format_http_payload(raw_http)
    assert '"ok": true' in pretty

    # 4. Repro commands (curl, Resolve-DnsName, Test-NetConnection), Filtered LLM slice, Batch HTTP export
    store_all, _ = _load_sample("all_in_one")
    http_req_idx = next(i for i in range(len(store_all)) if (store_all.app_meta[i] or {}).get("http.request.method"))
    dns_idx = next(i for i in range(len(store_all)) if store_all.protocols[i] == "DNS")
    assert format_packet_as_repro_command(store_all, http_req_idx).startswith("curl ")
    assert format_packet_as_repro_command(store_all, dns_idx).startswith("Resolve-DnsName ")

    filtered_md = format_filtered_view_for_llm(store_all, range(5), filter_expr="dns", anonymize=True)
    assert "| No. | Time (s) |" in filtered_md
    assert "192.168.1.10" not in filtered_md

    objs = extract_http_objects(store_all)
    out_dir = tmp_path / "http_objs"
    assert export_all_http_objects(out_dir, objs) == len(objs)
    assert len(list(out_dir.iterdir())) == len(objs)


def test_wave3_resolved_addresses_and_mutable_color_rules():
    from modules.packet_analyzer.analysis.stats import compute_resolved_addresses

    store, _ = _load_sample("all_in_one")
    resolved = compute_resolved_addresses(store)
    assert any(r.resolved_name == "ASUS" for r in resolved)
    assert any("Cloudflare" in r.resolved_name or "steampowered" in r.resolved_name for r in resolved)

    # Disabling rule 0 (Bad TCP / Errors) changes color assignments cleanly
    had_rule0 = sum(1 for cid in store.color_rule_ids if cid == 0)
    assert had_rule0 > 0
    store.recompute_colors({0})
    assert all(cid != 0 for cid in store.color_rule_ids)
    store.recompute_colors(set())
    assert sum(1 for cid in store.color_rule_ids if cid == 0) == had_rule0


def test_wave4_port_usage_and_packet_diff_llm():
    from modules.packet_analyzer.analysis.stats import compute_port_usage
    from modules.packet_analyzer.export.exporters import format_packet_diff_for_llm

    store, _ = _load_sample("all_in_one")
    ports = compute_port_usage(store)
    assert len(ports) > 0
    port_nums = {p.port for p in ports}
    assert 53 in port_nums or 443 in port_nums or 80 in port_nums

    diff_md = format_packet_diff_for_llm(store, 0, 1, anonymize=True)
    assert "# Packet Diff Request — Frame #1 vs Frame #2" in diff_md
    assert "Field" in diff_md
    assert "192.168.1.10" not in diff_md


def test_wave5_service_filter_code_breakdown_llm_presets_and_notes():
    from modules.packet_analyzer.analysis.stats import compute_dns_http_code_breakdown
    from modules.packet_analyzer.export.exporters import (
        apply_llm_prompt_preset,
        format_notes_timeline_for_llm,
    )
    from modules.packet_analyzer.filters.engine import compile_filter

    store, _ = _load_sample("all_in_one")

    # 1. Service name filter (`service == "dns"` / `service == "http"`)
    cf_dns = compile_filter('service == "dns"')
    assert len(cf_dns.match_indices(store)) > 0

    # 2. DNS & HTTP code breakdown
    codes = compute_dns_http_code_breakdown(store)
    protos = {c.protocol for c in codes}
    assert "DNS" in protos and "HTTP" in protos

    # 3. LLM prompt presets & Notes timeline
    base = "# Summary"
    gaming = apply_llm_prompt_preset(base, "gaming")
    assert "Gaming Latency & Jitter" in gaming
    assert apply_llm_prompt_preset(base, "general") == base

    store.toggle_mark(0)
    store.set_comment(1, "Investigating spike")
    tl = format_notes_timeline_for_llm(store, anonymize=True)
    assert "# Packet Incident Timeline (2 Annotated Frames)" in tl
    assert "Investigating spike" in tl
    assert "192.168.1.10" not in tl


def test_wave6_fuzzy_autocomplete_frequency_and_windows_context():
    from modules.packet_analyzer.export.exporters import format_capture_summary_for_llm
    from modules.packet_analyzer.filters.engine import validate_filter

    store, findings = _load_sample("all_in_one")

    # 1. Fuzzy autocomplete (`retr` -> `tcp.retrans` / `tcp.analysis.retransmission`)
    sugg = validate_filter("retr", 4, store=store).suggestions
    labels = [s.label for s in sugg]
    assert any("retrans" in lb for lb in labels)

    # 2. Value frequency counts in autocomplete (`ip.src == `)
    val_sugg = validate_filter("ip.src == ", 10, store=store).suggestions
    assert len(val_sugg) > 0
    assert any("pkts)" in s.label for s in val_sugg)

    # 3. Local Windows PC Context included in capture summary
    summary = format_capture_summary_for_llm(store, findings, anonymize=False)
    assert "Windows PC Context" in summary

    # 4. UDP Gaming Stability Score present on all_in_one sample
    jitter_f = [f for f in findings if f.finding_id == "udp.jitter"]
    assert jitter_f and "Stability" in jitter_f[0].title
