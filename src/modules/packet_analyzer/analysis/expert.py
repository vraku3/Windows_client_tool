"""Automated Expert Findings Engine (20+ Network & Windows Client Detectors)."""
from __future__ import annotations

from collections import defaultdict
import statistics
from typing import Any

from modules.packet_analyzer.store.models import (
    EXPERT_MASK_DUP_ACK,
    EXPERT_MASK_ERROR,
    EXPERT_MASK_FAST_RETRANS,
    EXPERT_MASK_NOTE,
    EXPERT_MASK_OUT_OF_ORDER,
    EXPERT_MASK_PKTMON_DROP,
    EXPERT_MASK_RETRANS,
    EXPERT_MASK_WARNING,
    EXPERT_MASK_ZERO_WINDOW,
    ExpertFinding,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
)
from modules.packet_analyzer.store.packet_store import PacketStore


def analyze_store(store: PacketStore) -> list[ExpertFinding]:
    """Run all automated TCP/DNS/HTTP/TLS/DHCP/ARP/ICMP/UDP/SMB/Windows detectors.

    Also annotates `store.expert_masks` and calculated response times (`dns.time`,
    `http.time`, `smb2.time`) so display filters and row color rules reflect findings.
    """
    n = len(store)
    if n == 0:
        return []

    findings: list[ExpertFinding] = []

    # Collectors: finding_key -> list of 1-based frame numbers
    tcp_resets: list[int] = []
    tcp_retrans: list[int] = []
    tcp_fast_retrans: list[int] = []
    tcp_dup_acks: list[int] = []
    tcp_ooo: list[int] = []
    tcp_zero_win: list[int] = []
    tcp_syn_retrans: list[int] = []
    rdp_resets: list[int] = []

    dns_nxdomain: list[int] = []
    dns_servfail: list[int] = []
    dns_slow: list[int] = []
    dns_timeouts: list[int] = []
    dns_max_ms: float = 0.0

    http_5xx: list[int] = []
    http_4xx: list[int] = []
    http_3xx_by_host: dict[str, list[int]] = defaultdict(list)
    http_slow: list[int] = []
    http_max_ms: float = 0.0
    cleartext_http: list[int] = []
    cleartext_login: list[int] = []

    tls_fatal: list[int] = []
    tls_alert_descs: list[str] = []

    icmp_mtu: list[int] = []
    icmp_unreach: list[int] = []

    arp_dup_frames: list[int] = []
    arp_dup_ips: set[str] = set()
    apipa_frames: list[int] = []

    smb_errors: list[int] = []
    smb_v1_frames: list[int] = []
    smb_slow: list[int] = []
    smb_max_ms: float = 0.0

    llmnr_nbns_frames: list[int] = []
    pktmon_drops: list[int] = []
    pktmon_reasons: set[str] = set()
    tls_legacy_frames: list[int] = []
    dns_large_frames: list[int] = []
    win_do_frames: list[int] = []
    dhcp_offer_servers: dict[str, list[int]] = defaultdict(list)
    syn_ports_by_src: dict[str, set[int]] = defaultdict(set)
    syn_frames_by_src: dict[str, list[int]] = defaultdict(list)

    # Tracking state
    # TCP per (stream_id, src, src_port): highest_seq_end, seen_seqs, last_seg, last_ack
    tcp_max_seq: dict[tuple[int, str, int], int] = {}
    tcp_seen_seq: dict[tuple[int, str, int], set[int]] = defaultdict(set)
    tcp_last_seg: dict[tuple[int, str, int], tuple[int, int, float]] = {}  # (seq, plen, ts)
    tcp_last_ack: dict[tuple[int, str, int], tuple[int, int]] = {}  # (ack_num, repeat_count)
    tcp_syn_seen: dict[tuple[int, str, int], list[int]] = defaultdict(list)
    tcp_syn_ts: dict[int, float] = {}
    tcp_synack_seen: set[int] = set()

    # DNS query tracker: (txid, qname) -> (idx, ts)
    dns_pending: dict[tuple[int, str], tuple[int, float]] = {}
    # HTTP request tracker per stream_id -> (idx, ts)
    http_pending: dict[int, tuple[int, float]] = {}
    # SMB2 request tracker per (stream_id, msg_id) -> (idx, ts)
    smb_pending: dict[tuple[int, int], tuple[int, float]] = {}
    # ARP ip -> first mac
    arp_ip_mac: dict[str, str] = {}
    # UDP flow timestamps for jitter detection: stream_id -> list[(idx, ts)]
    udp_flows: dict[int, list[tuple[int, float]]] = defaultdict(list)

    for i in range(n):
        frame_no = i + 1
        proto = store.protocols[i].upper()
        ip_proto = store.ip_protos[i]
        src = store.srcs[i]
        dst = store.dsts[i]
        sp = store.src_ports[i]
        dp = store.dst_ports[i]
        sid = store.stream_ids[i]
        ts = store.timestamps[i]
        meta: dict[str, Any] = store.app_meta[i] or {}

        # PktMon Windows Firewall / WFP drop
        drop_reason = store.drop_reasons.get(i, "")
        if drop_reason:
            pktmon_drops.append(frame_no)
            pktmon_reasons.add(drop_reason)
            store.set_expert_mask(i, EXPERT_MASK_ERROR | EXPERT_MASK_PKTMON_DROP)

        # APIPA 169.254.x.x detection
        if src.startswith("169.254.") or dst.startswith("169.254."):
            apipa_frames.append(frame_no)
            store.set_expert_mask(i, EXPERT_MASK_WARNING)

        # LLMNR / NBNS Windows fallback chatter
        if proto in ("LLMNR", "NBNS"):
            llmnr_nbns_frames.append(frame_no)
            store.set_expert_mask(i, EXPERT_MASK_NOTE)

        # TCP Analysis
        if ip_proto == 6:
            flags = store.tcp_flags[i]
            seq = store.tcp_seqs[i]
            ack = store.tcp_acks[i]
            win = store.tcp_wins[i]
            plen = store.tcp_payload_lens[i]
            dir_key = (sid, src, sp)

            if flags & TCP_RST:
                tcp_resets.append(frame_no)
                if 3389 in (sp, dp):
                    rdp_resets.append(frame_no)
                store.set_expert_mask(i, EXPERT_MASK_ERROR)

            if (flags & TCP_SYN) and not (flags & TCP_ACK):
                tcp_syn_seen[dir_key].append(frame_no)
                tcp_syn_ts.setdefault(sid, ts)
                syn_ports_by_src[src].add(dp)
                syn_frames_by_src[src].append(frame_no)
            if 7680 in (sp, dp):
                win_do_frames.append(frame_no)
            elif (flags & TCP_SYN) and (flags & TCP_ACK):
                tcp_synack_seen.add(sid)
                if sid in tcp_syn_ts:
                    irtt = max(0.0, ts - tcp_syn_ts[sid])
                    store.set_app_meta_value(i, "tcp.analysis.initial_rtt", irtt)

            # Zero window (non-SYN/RST)
            if win == 0 and not (flags & (TCP_SYN | TCP_RST)):
                tcp_zero_win.append(frame_no)
                store.set_expert_mask(i, EXPERT_MASK_WARNING | EXPERT_MASK_ZERO_WINDOW)

            # Retransmission & Out-of-order on segments carrying payload
            if plen > 0 and not (flags & TCP_SYN):
                # 1. Detect Wireshark-style TCP Keep-Alive: [ACK] only (no PSH/FIN/RST), 1-byte 0x00 payload
                is_keepalive = (
                    plen == 1
                    and (flags & TCP_ACK)
                    and not (flags & (TCP_PSH | TCP_FIN | TCP_RST))
                    and store.raw_frames[i].endswith(b"\x00")
                )
                # 2. Suppress PktMon intra-stack duplicate captures (< 1 ms apart, identical seq & len)
                prev_seg = tcp_last_seg.get(dir_key)
                is_stack_dup = (
                    prev_seg is not None
                    and prev_seg[0] == seq
                    and prev_seg[1] == plen
                    and abs(ts - prev_seg[2]) < 0.001
                )
                tcp_last_seg[dir_key] = (seq, plen, ts)

                if is_keepalive:
                    store.set_app_meta_value(i, "tcp.analysis.keep_alive", True)
                    if "[TCP Keep-Alive]" not in store.infos[i]:
                        store.infos[i] = f"[TCP Keep-Alive] {store.infos[i]}"

                if not is_keepalive and not is_stack_dup:
                    prev_max = tcp_max_seq.get(dir_key)
                    if seq in tcp_seen_seq[dir_key]:
                        # Check if reverse direction had >= 3 dup ACKs -> Fast Retransmission
                        rev_key = (sid, dst, dp)
                        rev_ack = tcp_last_ack.get(rev_key, (0, 0))
                        if rev_ack[1] >= 3 and rev_ack[0] == seq:
                            tcp_fast_retrans.append(frame_no)
                            store.set_expert_mask(
                                i, EXPERT_MASK_ERROR | EXPERT_MASK_RETRANS | EXPERT_MASK_FAST_RETRANS
                            )
                        else:
                            tcp_retrans.append(frame_no)
                            store.set_expert_mask(i, EXPERT_MASK_ERROR | EXPERT_MASK_RETRANS)
                    elif prev_max is not None and seq < prev_max:
                        tcp_ooo.append(frame_no)
                        store.set_expert_mask(i, EXPERT_MASK_WARNING | EXPERT_MASK_OUT_OF_ORDER)
                    tcp_seen_seq[dir_key].add(seq)
                    end_seq = seq + plen
                    if prev_max is None or end_seq > prev_max:
                        tcp_max_seq[dir_key] = end_seq

            # Pure ACK duplicate ACK tracking
            if (flags & TCP_ACK) and plen == 0 and not (flags & (TCP_SYN | TCP_RST)):
                prev_ack, cnt = tcp_last_ack.get(dir_key, (-1, 0))
                if ack == prev_ack:
                    cnt += 1
                    tcp_last_ack[dir_key] = (ack, cnt)
                    if cnt >= 2:
                        tcp_dup_acks.append(frame_no)
                        store.set_expert_mask(i, EXPERT_MASK_WARNING | EXPERT_MASK_DUP_ACK)
                else:
                    tcp_last_ack[dir_key] = (ack, 1)

        # UDP jitter collector (exclude DNS/DHCP/mDNS/SSDP/LLMNR)
        if ip_proto == 17 and proto == "UDP" and sid >= 0:
            udp_flows[sid].append((i, ts))

        # DNS
        if proto == "DNS" and meta:
            txid = meta.get("dns.id", 0)
            qname = str(meta.get("dns.qry.name", ""))
            is_resp = bool(meta.get("dns.flags.response", False))
            rcode = int(meta.get("dns.flags.rcode", 0))
            if not is_resp:
                dns_pending[(txid, qname)] = (i, ts)
            else:
                q_entry = dns_pending.pop((txid, qname), None)
                if q_entry is not None:
                    rtt = max(0.0, ts - q_entry[1])
                    store.set_app_meta_value(i, "dns.time", rtt)
                    if rtt > 0.2:
                        dns_slow.append(frame_no)
                        dns_max_ms = max(dns_max_ms, rtt * 1000.0)
                        store.set_expert_mask(i, EXPERT_MASK_WARNING)
                if rcode == 3:
                    dns_nxdomain.append(frame_no)
                    store.set_expert_mask(i, EXPERT_MASK_ERROR)
                elif rcode in (2, 5):
                    dns_servfail.append(frame_no)
                    store.set_expert_mask(i, EXPERT_MASK_ERROR)
                if store.lengths[i] > 512:
                    dns_large_frames.append(frame_no)
                    store.set_expert_mask(i, EXPERT_MASK_NOTE)

        # DHCP Rogue Server tracking
        if proto == "DHCP" and meta and meta.get("dhcp.type") == "Offer":
            srv = str(meta.get("dhcp.ip.server") or src)
            if srv and srv != "0.0.0.0":
                dhcp_offer_servers[srv].append(frame_no)

        # HTTP
        if proto == "HTTP" and meta:
            if "http.request.method" in meta:
                http_pending[sid] = (i, ts)
                uri_low = str(meta.get("http.request.uri", "")).lower()
                raw_low = store.raw_frames[i].lower()
                is_auth_target = any(k in uri_low for k in ("/login", "/signin", "/auth", "/token", "/oauth"))
                has_cred_body = (b"password=" in raw_low) or (b"authorization: basic" in raw_low)
                if (meta.get("http.request.method") == "POST" and (is_auth_target or has_cred_body)) or meta.get("http.has_auth"):
                    cleartext_login.append(frame_no)
                    store.set_expert_mask(i, EXPERT_MASK_WARNING)
                elif meta.get("http.request.method") == "POST":
                    cleartext_http.append(frame_no)
                    store.set_expert_mask(i, EXPERT_MASK_NOTE)
            elif "http.response.code" in meta:
                code = int(meta["http.response.code"])
                req = http_pending.pop(sid, None)
                if req is not None:
                    rtt = max(0.0, ts - req[1])
                    store.set_app_meta_value(i, "http.time", rtt)
                    if rtt > 1.0:
                        http_slow.append(frame_no)
                        http_max_ms = max(http_max_ms, rtt * 1000.0)
                        store.set_expert_mask(i, EXPERT_MASK_WARNING)
                if code >= 500:
                    http_5xx.append(frame_no)
                    store.set_expert_mask(i, EXPERT_MASK_ERROR)
                elif code >= 400:
                    http_4xx.append(frame_no)
                    store.set_expert_mask(i, EXPERT_MASK_WARNING)
                elif code in (301, 302, 307, 308):
                    http_3xx_by_host[src].append(frame_no)

        # TLS
        if proto == "TLS" and meta:
            if meta.get("tls.record.content_type") == 21 and meta.get("tls.alert_message.level") == 2:
                tls_fatal.append(frame_no)
                tls_alert_descs.append(str(meta.get("tls.alert_message.desc", "fatal")))
                store.set_expert_mask(i, EXPERT_MASK_ERROR)
            if meta.get("tls.record.version") in ("TLS 1.0", "TLS 1.1"):
                tls_legacy_frames.append(frame_no)
                store.set_expert_mask(i, EXPERT_MASK_WARNING)

        # ICMP / ICMPv6
        if proto in ("ICMP", "ICMPV6") and meta:
            itype = meta.get("icmp.type")
            icode = meta.get("icmp.code")
            if (proto == "ICMP" and itype == 3 and icode == 4) or (proto == "ICMPV6" and itype == 2):
                icmp_mtu.append(frame_no)
                store.set_expert_mask(i, EXPERT_MASK_ERROR)
            elif (proto == "ICMP" and itype == 3) or (proto == "ICMPV6" and itype == 1):
                icmp_unreach.append(frame_no)
                store.set_expert_mask(i, EXPERT_MASK_ERROR)

        # ARP Duplicate IP
        if proto == "ARP" and meta:
            spa = meta.get("arp.src.proto_ipv4", "")
            sha = meta.get("arp.src.hw_mac", "")
            if spa and spa != "0.0.0.0" and sha:
                prev_mac = arp_ip_mac.get(spa)
                if prev_mac is None:
                    arp_ip_mac[spa] = sha
                elif prev_mac != sha:
                    arp_dup_frames.append(frame_no)
                    arp_dup_ips.add(spa)
                    store.set_app_meta_value(i, "arp.duplicate-address-detected", True)
                    store.set_expert_mask(i, EXPERT_MASK_ERROR)

        # SMB1 / SMB2
        if proto in ("SMB", "SMB2", "SMB3") and meta:
            if meta.get("smb.version") == 1:
                smb_v1_frames.append(frame_no)
                store.set_expert_mask(i, EXPERT_MASK_WARNING)
            else:
                msg_id = int(meta.get("smb2.msg_id", 0))
                is_resp = bool(meta.get("smb2.is_response", False))
                st = str(meta.get("smb2.nt_status", "STATUS_SUCCESS"))
                if not is_resp:
                    smb_pending[(sid, msg_id)] = (i, ts)
                else:
                    req = smb_pending.pop((sid, msg_id), None)
                    if req is not None:
                        rtt = max(0.0, ts - req[1])
                        store.set_app_meta_value(i, "smb2.time", rtt)
                        if rtt > 0.25:
                            smb_slow.append(frame_no)
                            smb_max_ms = max(smb_max_ms, rtt * 1000.0)
                            store.set_expert_mask(i, EXPERT_MASK_WARNING)
                    if st not in ("STATUS_SUCCESS", "STATUS_MORE_PROCESSING_REQUIRED", "STATUS_END_OF_FILE", ""):
                        smb_errors.append(frame_no)
                        store.set_expert_mask(i, EXPERT_MASK_ERROR)

    # Post-pass: unanswered DNS queries
    for (_txid, _qname), (q_idx, _qts) in dns_pending.items():
        dns_timeouts.append(q_idx + 1)
        store.set_expert_mask(q_idx, EXPERT_MASK_ERROR)

    # Post-pass: repeated SYN with no SYN-ACK
    for (sid, _src, _sp), frames in tcp_syn_seen.items():
        if len(frames) >= 2 and sid not in tcp_synack_seen:
            tcp_syn_retrans.extend(frames)
            for fn in frames:
                store.set_expert_mask(fn - 1, EXPERT_MASK_ERROR)

    # Post-pass: UDP jitter spikes (gaming / VoIP)
    udp_jitter_frames: list[int] = []
    udp_max_gap_ms = 0.0
    for _sid, pts in udp_flows.items():
        if len(pts) < 5:
            continue
        deltas = [pts[k][1] - pts[k - 1][1] for k in range(1, len(pts))]
        med = statistics.median(deltas)
        threshold = max(0.05, med * 3.0)
        for k, d in enumerate(deltas, start=1):
            if d > threshold:
                idx = pts[k][0]
                udp_jitter_frames.append(idx + 1)
                udp_max_gap_ms = max(udp_max_gap_ms, d * 1000.0)
                store.set_expert_mask(idx, EXPERT_MASK_WARNING)

    # Build human-friendly ExpertFinding objects
    def _add(
        fid: str,
        sev: str,
        cat: str,
        title: str,
        what: str,
        why: str,
        fix: str,
        frames: list[int],
        fexpr: str,
    ) -> None:
        if not frames:
            return
        unique = tuple(sorted(set(frames)))
        findings.append(
            ExpertFinding(
                finding_id=fid,
                severity=sev,
                category=cat,
                title=title,
                what_happened=what,
                why_it_matters=why,
                how_to_fix=fix,
                packet_numbers=unique,
                filter_expr=fexpr,
            )
        )

    _add(
        "pktmon.wfp_drop", "error", "SMB/Windows",
        f"Windows Stack / Firewall Dropped Packets ({len(pktmon_drops)})",
        f"Windows PktMon recorded {len(pktmon_drops)} packet(s) dropped inside the OS stack: {', '.join(sorted(pktmon_reasons))}.",
        "Traffic was blocked locally before leaving or reaching the application — Wireshark/Npcap alone cannot show this.",
        "Open Windows Defender Firewall (or WinClientTool > Security > Firewall) and check inbound/outbound rules for the blocked port and application.",
        pktmon_drops, "pktmon.drop",
    )
    _add(
        "arp.duplicate_ip", "error", "DHCP/ARP",
        f"IP Address Conflict Detected ({', '.join(sorted(arp_dup_ips))})",
        f"Two different hardware MAC addresses claimed the same IPv4 address ({', '.join(sorted(arp_dup_ips))}).",
        "Causes severe intermittent disconnects as LAN traffic randomly switches between two devices.",
        "Check the two conflicting MAC addresses in the Packet List, change any static IP to DHCP, or fix the duplicate router reservation.",
        arp_dup_frames, "arp.duplicate-address-detected",
    )
    _add(
        "icmp.frag_needed", "error", "ICMP",
        f"MTU Blackhole: ICMP Fragmentation Needed ({len(icmp_mtu)})",
        "A router dropped a large packet with Don't Fragment set because it exceeded the path MTU.",
        "Small pings work, but websites stall halfway or downloads/games freeze.",
        "Lower your NIC or VPN adapter MTU (e.g. 1400 or 1420) or enable MSS clamping on your router.",
        icmp_mtu, "icmp.type == 3 && icmp.code == 4",
    )
    _add(
        "icmp.unreachable", "error", "ICMP",
        f"ICMP Destination / Port Unreachable ({len(icmp_unreach)})",
        "A router or host reported that the target network, host, or UDP port is unreachable.",
        "Connections fail immediately — usually a closed service port or firewall rejection.",
        "Verify the target IP/port is open and not blocked by Windows Firewall or your router.",
        icmp_unreach, "icmp.type == 3",
    )
    _add(
        "tls.fatal_alert", "error", "TLS",
        f"HTTPS / TLS Fatal Handshake Alert ({', '.join(sorted(set(tls_alert_descs)))})",
        f"An HTTPS/TLS connection aborted with a fatal alert ({', '.join(sorted(set(tls_alert_descs)))}).",
        "Browsers and apps refuse to connect when certificates are expired, untrusted, or protocol versions mismatch.",
        "Verify your Windows date/time is accurate, check if antivirus HTTPS scanning is injecting a cert, and inspect the TLS layer.",
        tls_fatal, "tls.alert_message.level == 2",
    )
    _add(
        "tcp.rst", "error", "TCP",
        f"TCP Connection Resets (RST) ({len(tcp_resets)} packets)",
        "One or more TCP connections were abruptly aborted with a Reset (RST) instead of closing cleanly.",
        "Causes instant disconnects, 'Connection Reset' browser errors, or refused ports.",
        "Check Windows Defender Firewall, confirm the destination service is running, and test with Test-NetConnection.",
        tcp_resets, "tcp.flags.reset == 1",
    )
    _add(
        "rdp.rst", "error", "SMB/Windows",
        f"Remote Desktop (RDP 3389) Connection Reset ({len(rdp_resets)})",
        "An RDP connection on port 3389 was abruptly reset.",
        "Remote Desktop sessions fail immediately or drop during NLA/TLS negotiation.",
        "Confirm Remote Desktop is enabled on the target PC, check Windows Firewall port 3389, and verify NLA credentials.",
        rdp_resets, "tcp.port == 3389 && tcp.flags.reset == 1",
    )
    _add(
        "tcp.syn_retrans", "error", "TCP",
        f"Unanswered TCP Connection Attempts (SYN Retransmits: {len(tcp_syn_retrans)})",
        "Your PC sent repeated SYN packets to open a connection, but never received a SYN-ACK reply.",
        "Applications hang on 'Connecting...' until they time out.",
        "Verify the host is online, check outbound/inbound firewall rules, and check VPN/proxy routing.",
        tcp_syn_retrans, "tcp.flags.syn == 1 && tcp.flags.ack == 0",
    )
    _add(
        "dns.nxdomain", "error", "DNS",
        f"DNS Domain Not Found (NXDOMAIN: {len(dns_nxdomain)})",
        "The DNS server reported that one or more requested domain names do not exist.",
        "Websites fail with DNS_PROBE_FINISHED_NXDOMAIN or apps cannot reach their backend.",
        "Check spelling, run 'ipconfig /flushdns', and check your HOSTS file or ad-blocker/Pi-hole blocklists.",
        dns_nxdomain, "dns.flags.rcode == 3",
    )
    _add(
        "dns.servfail", "error", "DNS",
        f"DNS Server Failure / Refused ({len(dns_servfail)})",
        "Your configured DNS server returned SERVFAIL or REFUSED.",
        "Internet feels offline even though Wi-Fi/Ethernet is connected.",
        "Test switching DNS to 1.1.1.1 (Cloudflare) or 8.8.8.8 (Google) in Network Diagnostics > DNS Switcher, or restart your router.",
        dns_servfail, "dns.flags.rcode in {2 5}",
    )
    _add(
        "dns.timeout", "error", "DNS",
        f"Unanswered DNS Queries ({len(dns_timeouts)})",
        "DNS queries were sent with no matching response captured.",
        "Every new website lookup stalls for 2-5 seconds before falling back or failing.",
        "Verify your DNS server is reachable, check if a VPN/firewall blocks UDP 53, or enable DNS-over-HTTPS (DoH).",
        dns_timeouts, "dns && dns.flags.response == 0",
    )
    _add(
        "http.5xx", "error", "HTTP",
        f"HTTP 5xx Server Errors ({len(http_5xx)})",
        "A remote web or API server returned a 5xx Internal Server Error.",
        "The service failed on the server side — not caused by your PC's network.",
        "Open Follow Stream on the failing HTTP flow to read the server's error response body.",
        http_5xx, "http.response.code >= 500",
    )
    _add(
        "security.cleartext_login", "warning", "Security",
        f"Cleartext HTTP Login / Credentials Detected ({len(cleartext_login)})",
        "An unencrypted HTTP request sent credentials, an Authorization header, or a POST to a login/auth endpoint.",
        "Anyone on the same Wi-Fi/LAN or ISP path can read passwords or session tokens in plain text.",
        "Switch the site, router admin page, or app to HTTPS immediately and rotate any exposed passwords.",
        cleartext_login, 'http.request.method == "POST"',
    )
    _add(
        "smb.error", "error", "SMB/Windows",
        f"Windows / NAS SMB2 Share Errors ({len(smb_errors)})",
        "A local SMB2/3 file-sharing operation returned an error (e.g. STATUS_ACCESS_DENIED).",
        "File copies, mapped drives, or NAS media playback fail.",
        "Check saved credentials in Windows Credential Manager and verify share/folder permissions on the NAS.",
        smb_errors, 'smb2.nt_status != "STATUS_SUCCESS"',
    )
    _add(
        "tcp.fast_retrans", "warning", "TCP",
        f"TCP Fast Retransmissions ({len(tcp_fast_retrans)} packets)",
        "Sender immediately re-sent lost TCP segments after receiving 3 duplicate ACKs.",
        "Indicates active packet loss on Wi-Fi, Ethernet, or your ISP link.",
        "Test on wired Ethernet vs. Wi-Fi, update NIC drivers, and check router QoS/bufferbloat.",
        tcp_fast_retrans, "tcp.analysis.fast_retransmission",
    )
    _add(
        "tcp.retrans", "warning", "TCP",
        f"TCP Retransmissions ({len(tcp_retrans)} packets)",
        "TCP segments had to be re-sent because the original packets were not acknowledged in time.",
        "Directly causes lag spikes, rubber-banding, choppy streams, and slow downloads.",
        "Check Wi-Fi signal/interference, test with Ethernet, and check for bandwidth saturation or ISP congestion.",
        tcp_retrans, "tcp.analysis.retransmission",
    )
    _add(
        "tcp.zero_window", "warning", "TCP",
        f"TCP Zero Window Stalls ({len(tcp_zero_win)} packets)",
        "A receiver advertised a 0-byte TCP buffer, pausing all data transfer.",
        "File transfers or downloads stall even on a fast gigabit network.",
        "The receiving PC or NAS is CPU/disk bottlenecked and cannot drain its socket buffer fast enough.",
        tcp_zero_win, "tcp.analysis.zero_window",
    )
    _add(
        "tcp.dup_ack_ooo", "warning", "TCP",
        f"TCP Duplicate ACKs / Out-of-Order ({len(tcp_dup_acks) + len(tcp_ooo)} packets)",
        "Segments arrived out of order or triggered repeated duplicate acknowledgments.",
        "Early warning sign of packet loss, Wi-Fi retries, or congested routing.",
        "Check Wi-Fi channel congestion and NIC offload settings (RSC/LSO).",
        tcp_dup_acks + tcp_ooo, "tcp.analysis.duplicate_ack || tcp.analysis.out_of_order",
    )
    _add(
        "dns.slow", "warning", "DNS",
        f"Slow DNS Lookups (max {dns_max_ms:.0f} ms, {len(dns_slow)} responses)",
        f"DNS answers took longer than 200 ms (peak {dns_max_ms:.0f} ms).",
        "Makes web browsing feel sluggish before every new page starts loading.",
        "Benchmark faster DNS resolvers (1.1.1.1 / 8.8.8.8 / 9.9.9.9) in Network Diagnostics > DNS Privacy.",
        dns_slow, "dns.time > 0.2",
    )
    _add(
        "http.4xx", "warning", "HTTP",
        f"HTTP 4xx Client Errors ({len(http_4xx)})",
        "The web server rejected one or more HTTP requests (e.g. 404 Not Found, 401/403 Denied).",
        "Broken links, missing API endpoints, or expired auth sessions.",
        "Use Follow Stream to inspect the exact requested URL and server message.",
        http_4xx, "http.response.code >= 400 && http.response.code < 500",
    )
    _add(
        "http.slow", "warning", "HTTP",
        f"Slow HTTP Responses (max {http_max_ms:.0f} ms, {len(http_slow)} responses)",
        f"HTTP server responses took over 1 second (peak {http_max_ms:.0f} ms).",
        "Web pages spin or API calls feel slow — usually server processing delay rather than your internet speed.",
        "Compare TCP handshake latency vs HTTP response time to isolate server vs network delay.",
        http_slow, "http.time > 1.0",
    )
    udp_stability = max(0, min(100, 100 - int(udp_max_gap_ms / 4.0) - len(udp_jitter_frames) * 3))
    _add(
        "udp.jitter", "warning", "UDP",
        f"Real-Time UDP Jitter / Lag Spikes (max gap {udp_max_gap_ms:.0f} ms | Stability {udp_stability}/100)",
        f"A steady UDP stream (gaming/VoIP) experienced {len(udp_jitter_frames)} sudden timing gap(s) up to {udp_max_gap_ms:.0f} ms (Stability Score: {udp_stability}/100).",
        "Causes voice roboting/cutouts in Discord or micro-stutters/rubber-banding in online games.",
        "Switch from Wi-Fi to Ethernet, enable router QoS/SQM, and pause background downloads (Windows Update/Steam/OneDrive).",
        udp_jitter_frames, "udp && frame.time_delta > 0.05",
    )
    redirect_loop_frames = [fn for frames in http_3xx_by_host.values() if len(frames) >= 5 for fn in frames]
    for fn in redirect_loop_frames:
        store.set_expert_mask(fn - 1, EXPERT_MASK_WARNING)
    _add(
        "http.redirect_loop", "warning", "HTTP",
        f"Possible HTTP Redirect Loop ({len(redirect_loop_frames)} 3xx redirects)",
        "The same server returned 5 or more HTTP 301/302/307/308 redirects in quick succession.",
        "Browsers abort with 'ERR_TOO_MANY_REDIRECTS' when cookies, HTTPS rules, or reverse proxies loop.",
        "Open Follow Stream on the HTTP conversation to inspect the Location header chain and clear site cookies.",
        redirect_loop_frames, "http.response.code >= 300 && http.response.code < 400",
    )
    _add(
        "smb.slow", "warning", "SMB/Windows",
        f"Slow SMB2 File Share Operations (max {smb_max_ms:.0f} ms)",
        f"Local NAS/SMB file reads or writes took over 250 ms (peak {smb_max_ms:.0f} ms).",
        "File Explorer pauses or 4K NAS playback stutters.",
        "Verify Gigabit/2.5GbE link speed, check NAS disk health, and ensure no antivirus scan is throttling the share.",
        smb_slow, "smb2.time > 0.25",
    )
    _add(
        "smb.v1", "warning", "Security",
        f"Legacy SMBv1 Traffic Detected ({len(smb_v1_frames)} packets)",
        "A device attempted to use obsolete SMBv1 file sharing.",
        "Windows 10/11 disables SMBv1 by default for security; old NAS devices may fail to connect.",
        "Enable SMBv2/SMBv3 in your NAS firmware settings instead of re-enabling insecure SMBv1.",
        smb_v1_frames, "smb2",
    )
    _add(
        "dhcp.apipa", "warning", "DHCP/ARP",
        f"APIPA Link-Local Address (169.254.x.x) Detected ({len(apipa_frames)} packets)",
        "Traffic used a self-assigned 169.254.x.x IP address, indicating DHCP failed to assign a router IP.",
        "Your PC will have no internet access until it receives a valid DHCP lease.",
        "Check Ethernet cable / Wi-Fi password, restart your router, and run 'ipconfig /release && ipconfig /renew'.",
        apipa_frames, "ip.addr == 169.254.0.0/16",
    )
    _add(
        "windows.llmnr_nbns", "note", "SMB/Windows",
        f"Windows LLMNR / NetBIOS Fallback Chatter ({len(llmnr_nbns_frames)} packets)",
        "Windows fell back to local multicast/broadcast name resolution (LLMNR/NBNS) after DNS missed.",
        "Adds extra local broadcast chatter and small delays when looking up nonexistent local names.",
        "Normal on home workgroup LANs; if excessive, check misconfigured mapped drives or offline NAS shortcuts.",
        llmnr_nbns_frames, "llmnr || nbns",
    )
    _add(
        "security.cleartext_http", "note", "Security",
        f"Unencrypted HTTP Form / Auth Traffic ({len(cleartext_http)} packets)",
        "HTTP POST requests or Authorization headers were sent over unencrypted plain HTTP.",
        "Anyone on the same Wi-Fi/LAN can read the transmitted payload in cleartext.",
        "Prefer HTTPS (https://) whenever the target website or local service supports TLS.",
        cleartext_http, "http",
    )
    # Port Scan Detector (>15 distinct destination ports SYN from one source)
    for scanner_ip, dports in syn_ports_by_src.items():
        if len(dports) >= 15:
            s_frames = syn_frames_by_src[scanner_ip]
            for fn in s_frames:
                store.set_expert_mask(fn - 1, EXPERT_MASK_WARNING)
            _add(
                f"security.port_scan.{scanner_ip}", "warning", "Security",
                f"Possible TCP Port Scan from {scanner_ip} ({len(dports)} ports)",
                f"Host {scanner_ip} sent TCP SYN probes to {len(dports)} distinct destination ports.",
                "Rapid multi-port SYN sweeps indicate a network scanner, misbehaving discovery tool, or reconnaissance.",
                "Verify if you ran a port scanner; otherwise check Windows Defender Firewall and identify the source device.",
                s_frames, f"ip.src == {scanner_ip} && tcp.flags.syn == 1 && tcp.flags.ack == 0",
            )
    _add(
        "security.tls_legacy", "warning", "Security",
        f"Deprecated TLS 1.0 / 1.1 Protocol Detected ({len(tls_legacy_frames)} packets)",
        "Traffic negotiated obsolete TLS 1.0 or TLS 1.1 encryption.",
        "Modern websites and Windows 11 deprecate TLS 1.0/1.1 due to known cryptographic weaknesses.",
        "Update the legacy application, router firmware, or NAS to support TLS 1.2 / TLS 1.3.",
        tls_legacy_frames, "tls",
    )
    if len(dhcp_offer_servers) >= 2:
        srvs = sorted(dhcp_offer_servers.keys())
        all_offer_frames = [fn for fl in dhcp_offer_servers.values() for fn in fl]
        for fn in all_offer_frames:
            store.set_expert_mask(fn - 1, EXPERT_MASK_ERROR)
        _add(
            "dhcp.rogue_server", "error", "DHCP/ARP",
            f"Multiple / Conflicting DHCP Servers Detected ({', '.join(srvs)})",
            f"Two different DHCP servers ({', '.join(srvs)}) sent DHCP Offers on the same LAN.",
            "Causes devices to receive conflicting IP addresses, broken gateways, or intermittent internet loss.",
            "Disable the extra DHCP server on any secondary router, mesh extender, or Wi-Fi repeater (use AP/Bridge mode).",
            all_offer_frames, 'dhcp.type == "Offer"',
        )
    if win_do_frames and (len(win_do_frames) / max(1, n)) >= 0.25:
        _add(
            "windows.delivery_opt", "note", "SMB/Windows",
            f"Windows Delivery Optimization Background Traffic ({len(win_do_frames)} packets)",
            "TCP port 7680 (Windows Update P2P Delivery Optimization) accounted for a large share of capture packets.",
            "Can cause gaming latency spikes or saturate upload bandwidth during background Windows updates.",
            "Open Windows Settings -> Windows Update -> Advanced options -> Delivery Optimization and limit bandwidth.",
            win_do_frames, "tcp.port == 7680",
        )
    _add(
        "dns.large_response", "note", "DNS",
        f"Large DNS Responses >512 Bytes ({len(dns_large_frames)} packets)",
        "DNS responses exceeded the classic 512-byte UDP limit (EDNS0 / DNSSEC / large TXT records).",
        "Normal for DNSSEC or SPF/TXT records, though unusual bursts can indicate tunneling or fragmentation.",
        "Inspect the DNS response in the Protocol Tree to verify the domain and record type.",
        dns_large_frames, "dns && frame.len > 512",
    )

    sev_rank = {"error": 0, "warning": 1, "note": 2, "chat": 3}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), -len(f.packet_numbers), f.title))
    return findings
