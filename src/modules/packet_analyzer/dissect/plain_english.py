"""Plain-English packet explanation generator for beginners and power users."""
from __future__ import annotations

from modules.packet_analyzer.store.models import (
    EXPERT_MASK_DUP_ACK,
    EXPERT_MASK_OUT_OF_ORDER,
    EXPERT_MASK_PKTMON_DROP,
    EXPERT_MASK_RETRANS,
    EXPERT_MASK_ZERO_WINDOW,
    PacketRecord,
    TCP_ACK,
    TCP_FIN,
    TCP_RST,
    TCP_SYN,
)
from modules.packet_analyzer.store.resolvers import NameResolver


def explain_packet(pkt: PacketRecord, resolver: NameResolver | None = None) -> tuple[str, str]:
    """Return `(headline, detail)` explaining a packet in clear plain English."""
    src = pkt.src or "Unknown"
    dst = pkt.dst or "Unknown"
    if resolver:
        s_name = resolver.resolve_ip(src)
        d_name = resolver.resolve_ip(dst)
        if s_name:
            src = f"{src} ({s_name})"
        if d_name:
            dst = f"{dst} ({d_name})"

    proc_note = f" [{pkt.process_name}]" if pkt.process_name else ""
    meta = pkt.app_meta or {}
    proto = pkt.protocol.upper()

    # PktMon Windows Firewall drop takes top priority
    if pkt.expert_mask & EXPERT_MASK_PKTMON_DROP or pkt.drop_reason:
        return (
            f"Windows Dropped This Packet ({pkt.drop_reason or 'WFP / Firewall'})",
            f"Frame #{pkt.frame_number}{proc_note} from {src} to {dst} ({proto}) was dropped inside "
            f"the Windows network stack. Reason: {pkt.drop_reason}. Check Windows Defender Firewall rules or NIC settings.",
        )

    if proto in ("DNS", "MDNS", "LLMNR", "NBNS"):
        qname = meta.get("dns.qry.name", "a domain")
        qtype = meta.get("dns.qry.type", "A")
        is_resp = meta.get("dns.flags.response", False)
        rcode = meta.get("dns.flags.rcode", 0)
        rtt = meta.get("dns.time")
        rtt_txt = f" in {rtt * 1000:.0f} ms" if isinstance(rtt, (int, float)) else ""
        if not is_resp:
            return (
                f"{proto} Lookup: Asking for '{qname}' ({qtype})",
                f"{src}{proc_note} asked {dst} to translate '{qname}' into an IP address.",
            )
        if rcode == 3:
            return (
                f"DNS Error: Domain '{qname}' Does Not Exist (NXDOMAIN)",
                f"{src} replied to {dst}{rtt_txt} saying '{qname}' could not be found. "
                "Check for typos, ad-blocker/Pi-hole blocks, or your HOSTS file.",
            )
        if rcode in (2, 5):
            return (
                f"DNS Server Failure for '{qname}' (RCODE {rcode})",
                f"DNS server {src} failed or refused to resolve '{qname}'{rtt_txt}. "
                "Try testing with Cloudflare (1.1.1.1) or Google (8.8.8.8) DNS.",
            )
        ans = ", ".join(meta.get("dns.a") or []) or "no IP records"
        return (
            f"{proto} Answer: '{qname}' -> {ans}",
            f"{src} answered {dst}{rtt_txt} for '{qname}' ({ans}).",
        )

    if proto == "HTTP":
        method = meta.get("http.request.method")
        code = meta.get("http.response.code")
        if method:
            host = meta.get("http.host", dst)
            uri = meta.get("http.request.uri", "/")
            return (
                f"Unencrypted HTTP {method} to {host}{uri}",
                f"{src}{proc_note} sent an unencrypted HTTP {method} request to {host}{uri}. "
                "Because this is plain HTTP (not HTTPS), headers and body are readable on the network.",
            )
        if code is not None:
            rtt = meta.get("http.time")
            rtt_txt = f" after {rtt * 1000:.0f} ms" if isinstance(rtt, (int, float)) else ""
            if code >= 500:
                return (
                    f"HTTP {code} Server Error{rtt_txt}",
                    f"Server {src} failed internally while answering {dst}. Inspect Follow Stream for the error body.",
                )
            if code >= 400:
                return (
                    f"HTTP {code} Client Error{rtt_txt}",
                    f"Server {src} rejected the request from {dst} (status {code}).",
                )
            return (
                f"HTTP {code} OK Response{rtt_txt}",
                f"Server {src} successfully returned data ({meta.get('http.content_type', 'payload')}) to {dst}.",
            )

    if proto == "TLS":
        sni = meta.get("tls.handshake.sni")
        hs = meta.get("tls.handshake.type")
        alert_lvl = meta.get("tls.alert_message.level")
        if alert_lvl:
            desc = meta.get("tls.alert_message.desc", "unknown")
            return (
                f"HTTPS / TLS Alert: {desc}",
                f"{src} sent a TLS alert ('{desc}') to {dst}. Fatal alerts abort the HTTPS connection — "
                "check system clock, expired certificates, or antivirus HTTPS scanning.",
            )
        if hs == 1:
            return (
                f"Starting HTTPS Connection to '{sni or dst}' (TLS ClientHello)",
                f"{src}{proc_note} began negotiating an encrypted HTTPS/TLS session with {dst}"
                + (f" for domain '{sni}'." if sni else "."),
            )
        if hs == 2:
            return (
                f"HTTPS Server Accepted Handshake (TLS ServerHello)",
                f"{src} selected the encryption cipher and version for the HTTPS session with {dst}.",
            )
        return (
            f"Encrypted HTTPS / TLS Traffic ({pkt.length} bytes)",
            f"Encrypted application data flowing between {src}{proc_note} and {dst}.",
        )

    if proto == "DHCP":
        dtype = meta.get("dhcp.type", "Message")
        yip = meta.get("dhcp.ip.your", "")
        return (
            f"DHCP {dtype}" + (f" ({yip})" if yip and yip != "0.0.0.0" else ""),
            f"Local IP address lease step ({dtype}) between {src} and {dst}.",
        )

    if proto == "ARP":
        return (
            f"Local Network MAC Lookup: {pkt.info}",
            "ARP maps IPv4 addresses to hardware MAC addresses on your local LAN/Wi-Fi.",
        )

    if proto in ("ICMP", "ICMPV6"):
        itype = meta.get("icmp.type")
        icode = meta.get("icmp.code")
        orig_p = meta.get("icmp.orig.proto")
        orig_dp = meta.get("icmp.orig.dstport")
        orig_dst = meta.get("icmp.orig.dst")
        orig_note = ""
        if orig_p and orig_dp:
            svc = resolver.resolve_port(int(orig_dp)) if resolver else None
            svc_txt = f" ({svc})" if svc else ""
            orig_note = f" Triggered by {orig_p} port {orig_dp}{svc_txt} to {orig_dst}."
        if itype == 3 and icode == 4:
            return (
                f"MTU Blackhole: Packet Too Large (ICMP Fragmentation Needed)",
                f"Router {src} dropped a packet from {dst} because it exceeded the link MTU ({meta.get('icmp.mtu', 'unknown')}).{orig_note}",
            )
        return (
            f"ICMP Control Message: {pkt.info}",
            f"Diagnostic or network error message sent from {src} to {dst}.{orig_note}",
        )

    if proto in ("SMB", "SMB2", "SMB3"):
        cmd = meta.get("smb2.cmd", "Operation")
        st = meta.get("smb2.nt_status", "STATUS_SUCCESS")
        if st not in ("STATUS_SUCCESS", ""):
            return (
                f"File Share Error: SMB {cmd} -> {st}",
                f"Windows/NAS file share operation between {src}{proc_note} and {dst} returned {st}.",
            )
        return (
            f"Windows / NAS File Sharing: SMB {cmd}",
            f"Local file-sharing traffic between {src}{proc_note} and {dst}.",
        )

    # TCP specific analysis flags
    if pkt.expert_mask & EXPERT_MASK_RETRANS:
        return (
            f"TCP Retransmission (Packet Loss Indicator)",
            f"{src}{proc_note} had to re-send data to {dst} because the original packet was not acknowledged.",
        )
    if pkt.expert_mask & EXPERT_MASK_ZERO_WINDOW:
        return (
            f"TCP Zero Window (Receiver Buffer Full)",
            f"{src} told {dst} to pause sending because its receive buffer is completely full.",
        )
    if pkt.expert_mask & EXPERT_MASK_DUP_ACK:
        return (
            f"TCP Duplicate ACK (Missing Packet Signal)",
            f"{src} repeated an ACK to {dst}, signaling that an earlier TCP segment may be missing or out of order.",
        )
    if pkt.expert_mask & EXPERT_MASK_OUT_OF_ORDER:
        return (
            f"TCP Out-of-Order Segment",
            f"A TCP packet from {src} to {dst} arrived out of sequence.",
        )
    if pkt.tcp_flags & TCP_RST:
        return (
            f"TCP Connection Abruptly Reset (RST)",
            f"{src}{proc_note} forcibly killed the TCP connection with {dst} (port {pkt.src_port} -> {pkt.dst_port}).",
        )
    if (pkt.tcp_flags & TCP_SYN) and not (pkt.tcp_flags & TCP_ACK):
        return (
            f"Opening New TCP Connection (SYN -> port {pkt.dst_port})",
            f"{src}{proc_note} is attempting to connect to {dst} on TCP port {pkt.dst_port}.",
        )
    if (pkt.tcp_flags & TCP_SYN) and (pkt.tcp_flags & TCP_ACK):
        return (
            f"TCP Connection Accepted (SYN-ACK from port {pkt.src_port})",
            f"{src} accepted the connection attempt from {dst}.",
        )
    if pkt.tcp_flags & TCP_FIN:
        return (
            f"Closing TCP Connection Gracefully (FIN)",
            f"{src}{proc_note} finished sending data and initiated a clean close with {dst}.",
        )

    return (
        f"{proto} Packet ({pkt.length} bytes): {src} -> {dst}",
        f"{pkt.info}{proc_note}",
    )
