"""Pure-Python Layer 7 dissectors (DNS, mDNS, LLMNR, NBNS, DHCP, HTTP, TLS/SNI, SMB1/2, QUIC, SSDP, RDP)."""
from __future__ import annotations

import socket
import struct
from typing import Any, Optional

from modules.packet_analyzer.store.models import ProtocolField, ProtocolLayer

DNS_RCODES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

DNS_QTYPES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

DHCP_MSG_TYPES: dict[int, str] = {
    1: "Discover",
    2: "Offer",
    3: "Request",
    4: "Decline",
    5: "ACK",
    6: "NAK",
    7: "Release",
    8: "Inform",
}

TLS_HANDSHAKE_TYPES: dict[int, str] = {
    1: "ClientHello",
    2: "ServerHello",
    11: "Certificate",
    12: "ServerKeyExchange",
    14: "ServerHelloDone",
    16: "ClientKeyExchange",
    20: "Finished",
}

TLS_VERSIONS: dict[int, str] = {
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

TLS_ALERT_DESCS: dict[int, str] = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    45: "certificate_expired",
    46: "certificate_unknown",
    48: "unknown_ca",
    50: "decode_error",
    70: "protocol_version",
    80: "internal_error",
    112: "unrecognized_name",
}

SMB2_CMDS: dict[int, str] = {
    0x0000: "Negotiate",
    0x0001: "SessionSetup",
    0x0002: "Logoff",
    0x0003: "TreeConnect",
    0x0004: "TreeDisconnect",
    0x0005: "Create",
    0x0006: "Close",
    0x0007: "Flush",
    0x0008: "Read",
    0x0009: "Write",
    0x000E: "QueryDirectory",
    0x0010: "QueryInfo",
}

SMB2_STATUSES: dict[int, str] = {
    0x00000000: "STATUS_SUCCESS",
    0xC0000016: "STATUS_MORE_PROCESSING_REQUIRED",
    0xC0000011: "STATUS_END_OF_FILE",
    0xC0000022: "STATUS_ACCESS_DENIED",
    0xC0000034: "STATUS_OBJECT_NAME_NOT_FOUND",
    0xC0000043: "STATUS_SHARING_VIOLATION",
    0xC000006D: "STATUS_LOGON_FAILURE",
    0xC00000CC: "STATUS_BAD_NETWORK_NAME",
}

_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")


def _read_dns_name(buf: bytes, start: int, msg_start: int) -> tuple[str, int]:
    labels: list[str] = []
    pos = start
    jumped = False
    end_pos = start
    steps = 0
    while pos < len(buf) and steps < 64:
        steps += 1
        length = buf[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0 and pos + 1 < len(buf):
            ptr = ((length & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                end_pos = pos + 2
            pos = msg_start + ptr
            jumped = True
            continue
        pos += 1
        if pos + length > len(buf):
            break
        labels.append(buf[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
        if not jumped:
            end_pos = pos
    return ".".join(labels), end_pos


def dissect_dns(
    raw: bytes, offset: int, end: int, proto_label: str = "DNS"
) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect DNS / mDNS / LLMNR / NBNS."""
    if end - offset < 12:
        return None, f"Malformed {proto_label}", {}
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", raw, offset)
    is_resp = bool(flags & 0x8000)
    rcode = flags & 0x000F
    rcode_name = DNS_RCODES.get(rcode, f"RCODE_{rcode}")

    qname = ""
    qtype_str = ""
    pos = offset + 12
    if qdcount > 0 and pos < end:
        qname, next_pos = _read_dns_name(raw, pos, offset)
        if next_pos + 4 <= end:
            qtype, _qclass = struct.unpack_from("!HH", raw, next_pos)
            qtype_str = DNS_QTYPES.get(qtype, str(qtype))
            pos = next_pos + 4

    answers: list[str] = []
    answer_ips: list[str] = []
    for _ in range(min(ancount, 8)):
        if pos >= end:
            break
        _aname, next_pos = _read_dns_name(raw, pos, offset)
        if next_pos + 10 > end:
            break
        atype, _aclass, _attl, rdlen = struct.unpack_from("!HHIH", raw, next_pos)
        rdata_off = next_pos + 10
        if rdata_off + rdlen > end:
            break
        if atype == 1 and rdlen == 4:
            ip = socket.inet_ntoa(raw[rdata_off : rdata_off + 4])
            answers.append(f"A {ip}")
            answer_ips.append(ip)
        elif atype == 28 and rdlen == 16:
            ip = socket.inet_ntop(socket.AF_INET6, raw[rdata_off : rdata_off + 16])
            answers.append(f"AAAA {ip}")
            answer_ips.append(ip)
        elif atype == 5:
            cname, _ = _read_dns_name(raw, rdata_off, offset)
            answers.append(f"CNAME {cname}")
        pos = rdata_off + rdlen

    if not is_resp:
        info = f"Standard query 0x{txid:04x} {qtype_str or 'A'} {qname}"
    else:
        ans_part = ", ".join(answers) if answers else rcode_name
        info = f"Standard query response 0x{txid:04x} {rcode_name} {qname} -> {ans_part}"

    fields = [
        ProtocolField("dns.id", "Transaction ID", f"0x{txid:04x}", txid, offset, 2,
                      "Matches a DNS response to its original query."),
        ProtocolField("dns.flags.response", "Message Type", "Response" if is_resp else "Query",
                      is_resp, offset + 2, 2, "Whether this packet is a DNS request or answer."),
        ProtocolField("dns.flags.rcode", "Response Code", f"{rcode} ({rcode_name})", rcode,
                      offset + 2, 2, "0=OK, 2=SERVFAIL, 3=NXDOMAIN (does not exist), 5=REFUSED."),
        ProtocolField("dns.qry.name", "Query Name", qname or "(empty)", qname, offset + 12,
                      max(1, min(len(qname) + 2, end - (offset + 12))),
                      "Domain name being resolved."),
    ]
    if qtype_str:
        fields.append(
            ProtocolField("dns.qry.type", "Query Type", qtype_str, qtype_str, offset + 12, 2,
                          "DNS record type requested (A=IPv4, AAAA=IPv6, CNAME, TXT, HTTPS).")
        )
    if answers:
        fields.append(
            ProtocolField("dns.a", "Answers", ", ".join(answers), answers, offset + 12,
                          max(1, end - (offset + 12)), "Resolved IP addresses or aliases.")
        )

    meta = {
        "dns.id": txid,
        "dns.flags.response": is_resp,
        "dns.flags.rcode": rcode,
        "dns.qry.name": qname,
        "dns.qry.type": qtype_str,
        "dns.a": answer_ips,
    }
    layer = ProtocolLayer(
        name=proto_label.lower(),
        display_name=f"Domain Name System ({proto_label})",
        summary=info,
        byte_offset=offset,
        byte_length=end - offset,
        fields=tuple(fields),
    )
    return layer, info, meta


def dissect_dhcp(raw: bytes, offset: int, end: int) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect DHCP/BOOTP over UDP 67/68."""
    if end - offset < 240:
        return None, "Malformed DHCP", {}
    op = raw[offset]
    xid = struct.unpack_from("!I", raw, offset + 4)[0]
    yiaddr = socket.inet_ntoa(raw[offset + 16 : offset + 20])
    siaddr = socket.inet_ntoa(raw[offset + 20 : offset + 24])
    chaddr = ":".join(f"{b:02x}" for b in raw[offset + 28 : offset + 34])

    msg_type = ""
    requested_ip = ""
    subnet_mask = ""
    router_ip = ""
    dns_servers: list[str] = []
    lease_time = 0
    pos = offset + 236
    if pos + 4 <= end and raw[pos : pos + 4] == b"\x63\x82\x53\x63":
        pos += 4
        while pos < end:
            opt = raw[pos]
            pos += 1
            if opt == 255:
                break
            if opt == 0 or pos >= end:
                continue
            olen = raw[pos]
            pos += 1
            if pos + olen > end:
                break
            val = raw[pos : pos + olen]
            if opt == 53 and olen >= 1:
                msg_type = DHCP_MSG_TYPES.get(val[0], f"Type {val[0]}")
            elif opt == 50 and olen == 4:
                requested_ip = socket.inet_ntoa(val)
            elif opt == 1 and olen == 4:
                subnet_mask = socket.inet_ntoa(val)
            elif opt == 3 and olen >= 4:
                router_ip = socket.inet_ntoa(val[:4])
            elif opt == 6 and olen >= 4:
                for k in range(0, olen - 3, 4):
                    dns_servers.append(socket.inet_ntoa(val[k : k + 4]))
            elif opt == 51 and olen == 4:
                lease_time = struct.unpack_from("!I", val, 0)[0]
            pos += olen

    label = msg_type or ("Boot Request" if op == 1 else "Boot Reply")
    ip_hint = yiaddr if yiaddr != "0.0.0.0" else requested_ip
    extra_parts = []
    if ip_hint:
        extra_parts.append(ip_hint)
    if router_ip:
        extra_parts.append(f"GW={router_ip}")
    if dns_servers:
        extra_parts.append(f"DNS={','.join(dns_servers[:2])}")
    if lease_time:
        extra_parts.append(f"Lease={lease_time}s")
    info = f"DHCP {label} - TxID 0x{xid:08x}" + (f" ({', '.join(extra_parts)})" if extra_parts else "")
    fields_list = [
        ProtocolField("dhcp.type", "Message Type", label, label, offset, 1,
                      "DHCP negotiation step (Discover -> Offer -> Request -> ACK/NAK)."),
        ProtocolField("dhcp.id", "Transaction ID", f"0x{xid:08x}", xid, offset + 4, 4,
                      "Identifier tying together one DHCP lease exchange."),
        ProtocolField("dhcp.ip.your", "Your (Client) IP", yiaddr, yiaddr, offset + 16, 4,
                      "IPv4 address offered or assigned by the DHCP server."),
        ProtocolField("dhcp.ip.server", "Server IP", siaddr, siaddr, offset + 20, 4,
                      "DHCP server IPv4 address."),
        ProtocolField("dhcp.hw.mac_addr", "Client MAC", chaddr, chaddr, offset + 28, 6,
                      "Hardware MAC address of the requesting device."),
    ]
    if subnet_mask:
        fields_list.append(ProtocolField("dhcp.option.subnet_mask", "Subnet Mask", subnet_mask, subnet_mask, offset + 240, 4, "Local LAN subnet mask."))
    if router_ip:
        fields_list.append(ProtocolField("dhcp.option.router", "Default Gateway", router_ip, router_ip, offset + 240, 4, "Router IP address assigned via DHCP."))
    if dns_servers:
        fields_list.append(ProtocolField("dhcp.option.dns", "DNS Servers", ", ".join(dns_servers), dns_servers, offset + 240, 4, "DNS resolver(s) assigned via DHCP."))
    if lease_time:
        fields_list.append(ProtocolField("dhcp.option.lease_time", "Lease Time", f"{lease_time}s", lease_time, offset + 240, 4, "Duration of the DHCP IP address lease."))
    fields = tuple(fields_list)
    meta = {"dhcp.type": label, "dhcp.ip.your": yiaddr, "dhcp.ip.server": siaddr, "dhcp.id": xid}
    layer = ProtocolLayer(
        name="dhcp",
        display_name="Dynamic Host Configuration Protocol (DHCP)",
        summary=info,
        byte_offset=offset,
        byte_length=end - offset,
        fields=fields,
    )
    return layer, info, meta


def dissect_http(raw: bytes, offset: int, end: int) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect HTTP/1.x request or response."""
    payload = raw[offset:end]
    if not payload:
        return None, "", {}

    is_req = payload.startswith(_HTTP_METHODS)
    is_resp = payload.startswith(b"HTTP/")
    if not is_req and not is_resp:
        return None, "", {}

    hdr_end = payload.find(b"\r\n\r\n")
    hdr_bytes = payload[:hdr_end] if hdr_end != -1 else payload[:1024]
    lines = hdr_bytes.decode("latin-1", errors="replace").split("\r\n")
    first_line = lines[0].strip() if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    fields: list[ProtocolField] = []
    meta: dict[str, Any] = {}
    if is_req:
        parts = first_line.split(" ", 2)
        method = parts[0] if len(parts) >= 1 else ""
        uri = parts[1] if len(parts) >= 2 else ""
        host = headers.get("host", "")
        info = f"{method} {uri} HTTP/1.1" + (f" (Host: {host})" if host else "")
        meta["http.request.method"] = method
        meta["http.request.uri"] = uri
        meta["http.host"] = host
        meta["http.has_auth"] = "authorization" in headers
        fields.append(
            ProtocolField("http.request.method", "Request Method", method, method, offset,
                          len(method), "HTTP action verb (GET, POST, PUT, DELETE).")
        )
        fields.append(
            ProtocolField("http.request.uri", "Request URI", uri, uri, offset,
                          min(len(first_line), len(payload)), "Path and query string requested.")
        )
        if host:
            fields.append(
                ProtocolField("http.host", "Host", host, host, offset, len(hdr_bytes),
                              "Target website or API domain.")
            )
    else:
        parts = first_line.split(" ", 2)
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        reason = parts[2] if len(parts) >= 3 else ""
        ctype = headers.get("content-type", "")
        info = f"HTTP/1.1 {code} {reason}" + (f" ({ctype.split(';')[0]})" if ctype else "")
        meta["http.response.code"] = code
        meta["http.content_type"] = ctype
        fields.append(
            ProtocolField("http.response.code", "Status Code", f"{code} {reason}".strip(), code,
                          offset, min(len(first_line), len(payload)),
                          "2xx=OK, 3xx=Redirect, 4xx=Client Error, 5xx=Server Error.")
        )
        if ctype:
            fields.append(
                ProtocolField("http.content_type", "Content-Type", ctype, ctype, offset,
                              len(hdr_bytes), "MIME type of the returned HTTP body.")
            )

    layer = ProtocolLayer(
        name="http",
        display_name="Hypertext Transfer Protocol (HTTP)",
        summary=info,
        byte_offset=offset,
        byte_length=end - offset,
        fields=tuple(fields),
    )
    return layer, info, meta


def _extract_tls_client_hello_exts(data: bytes, hs_off: int, hs_end: int) -> tuple[str, list[str], str]:
    """Extract `(sni, alpn_list, negotiated_max_version)` from a TLS ClientHello."""
    sni = ""
    alpns: list[str] = []
    max_ver = ""
    pos = hs_off + 4  # skip handshake type(1) + len(3)
    if pos + 34 > hs_end:
        return sni, alpns, max_ver
    pos += 34  # version(2) + random(32)
    if pos >= hs_end:
        return sni, alpns, max_ver
    sid_len = data[pos]
    pos += 1 + sid_len
    if pos + 2 > hs_end:
        return sni, alpns, max_ver
    cs_len = struct.unpack_from("!H", data, pos)[0]
    pos += 2 + cs_len
    if pos >= hs_end:
        return sni, alpns, max_ver
    comp_len = data[pos]
    pos += 1 + comp_len
    if pos + 2 > hs_end:
        return sni, alpns, max_ver
    ext_len = struct.unpack_from("!H", data, pos)[0]
    pos += 2
    ext_end = min(hs_end, pos + ext_len)
    while pos + 4 <= ext_end:
        etype, elen = struct.unpack_from("!HH", data, pos)
        pos += 4
        if pos + elen > ext_end:
            break
        if etype == 0 and elen >= 5:  # server_name (SNI)
            name_type = data[pos + 2]
            name_len = struct.unpack_from("!H", data, pos + 3)[0]
            if name_type == 0 and pos + 5 + name_len <= ext_end:
                sni = data[pos + 5 : pos + 5 + name_len].decode("ascii", errors="replace")
        elif etype == 16 and elen >= 3:  # ALPN
            apos = pos + 2
            aend = pos + elen
            while apos < aend:
                alen = data[apos]
                apos += 1
                if apos + alen <= aend:
                    alpns.append(data[apos : apos + alen].decode("ascii", errors="replace"))
                apos += alen
        elif etype == 43 and elen >= 3:  # supported_versions
            vlen = data[pos]
            for vp in range(pos + 1, min(pos + 1 + vlen, pos + elen) - 1, 2):
                v = struct.unpack_from("!H", data, vp)[0]
                if v == 0x0304:
                    max_ver = "TLS 1.3"
        pos += elen
    return sni, alpns, max_ver


def dissect_tls(raw: bytes, offset: int, end: int) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect TLS record layer, ClientHello/ServerHello (with SNI, ALPN, TLS 1.3), and Alerts."""
    if end - offset < 5:
        return None, "", {}
    ctype, version, rec_len = struct.unpack_from("!BHH", raw, offset)
    if ctype not in (20, 21, 22, 23) or version not in (0x0300, 0x0301, 0x0302, 0x0303, 0x0304):
        return None, "", {}

    ver_str = TLS_VERSIONS.get(version, f"0x{version:04x}")
    fields = [
        ProtocolField("tls.record.content_type", "Content Type", str(ctype), ctype, offset, 1,
                      "20=ChangeCipherSpec, 21=Alert, 22=Handshake, 23=Application Data."),
        ProtocolField("tls.record.version", "Record Version", ver_str, version, offset + 1, 2,
                      "TLS protocol version of the outer record."),
    ]
    meta: dict[str, Any] = {"tls.record.content_type": ctype, "tls.record.version": ver_str}
    rec_end = min(end, offset + 5 + rec_len)

    if ctype == 22 and offset + 9 <= rec_end:  # Handshake
        hs_type = raw[offset + 5]
        hs_name = TLS_HANDSHAKE_TYPES.get(hs_type, f"Handshake ({hs_type})")
        meta["tls.handshake.type"] = hs_type
        fields.append(
            ProtocolField("tls.handshake.type", "Handshake Type", f"{hs_name} ({hs_type})",
                          hs_type, offset + 5, 1, "TLS handshake step (1=ClientHello, 2=ServerHello).")
        )
        sni = ""
        alpns: list[str] = []
        if hs_type == 1:
            sni, alpns, max_ver = _extract_tls_client_hello_exts(raw, offset + 5, rec_end)
            if max_ver:
                ver_str = max_ver
                meta["tls.record.version"] = max_ver
            if sni:
                meta["tls.handshake.sni"] = sni
                fields.append(
                    ProtocolField("tls.handshake.sni", "Server Name (SNI)", sni, sni, offset + 5,
                                  rec_end - (offset + 5),
                                  "Domain name requested inside this HTTPS/TLS connection.")
                )
            if alpns:
                alpn_s = ", ".join(alpns)
                meta["tls.alpn"] = alpn_s
                fields.append(
                    ProtocolField("tls.alpn", "ALPN Protocols", alpn_s, alpn_s, offset + 5,
                                  rec_end - (offset + 5),
                                  "Application-Layer Protocol Negotiation (e.g. h2 = HTTP/2, http/1.1).")
                )
        extra = []
        if sni:
            extra.append(f"SNI={sni}")
        if alpns:
            extra.append(f"ALPN={','.join(alpns)}")
        info = f"{ver_str} {hs_name}" + (f" ({', '.join(extra)})" if extra else "")
    elif ctype == 21 and offset + 7 <= rec_end:  # Alert
        level = raw[offset + 5]
        desc = raw[offset + 6]
        lvl_name = {1: "Warning", 2: "Fatal"}.get(level, f"Level {level}")
        desc_name = TLS_ALERT_DESCS.get(desc, f"Alert {desc}")
        meta["tls.alert_message.level"] = level
        meta["tls.alert_message.desc"] = desc_name
        fields.append(
            ProtocolField("tls.alert_message.level", "Alert Level", f"{lvl_name} ({level})",
                          level, offset + 5, 1, "1=Warning, 2=Fatal (connection aborted).")
        )
        fields.append(
            ProtocolField("tls.alert_message.desc", "Alert Description", f"{desc_name} ({desc})",
                          desc_name, offset + 6, 1, "Exact reason for the TLS alert.")
        )
        info = f"{ver_str} Alert ({lvl_name}: {desc_name})"
    elif ctype == 23:
        info = f"{ver_str} Application Data ({rec_len} bytes)"
    else:
        info = f"{ver_str} Change Cipher Spec"

    layer = ProtocolLayer(
        name="tls",
        display_name="Transport Layer Security (TLS)",
        summary=info,
        byte_offset=offset,
        byte_length=end - offset,
        fields=tuple(fields),
    )
    return layer, info, meta


def dissect_smb(raw: bytes, offset: int, end: int) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect SMB1 and SMB2/3 over TCP 445 (with 4-byte NetBIOS session header)."""
    if end - offset < 8:
        return None, "", {}
    # NetBIOS Session Service 4-byte framing: 0x00 + 3-byte length
    smb_off = offset + 4 if raw[offset] == 0x00 else offset
    if end - smb_off < 8:
        return None, "", {}

    sig = raw[smb_off : smb_off + 4]
    if sig == b"\xffSMB":
        cmd = raw[smb_off + 4]
        info = f"SMBv1 Command 0x{cmd:02x} (Legacy / Insecure Protocol)"
        meta = {"smb.version": 1, "smb2.cmd": f"SMBv1_0x{cmd:02x}", "smb2.nt_status": "SMBV1_LEGACY"}
        layer = ProtocolLayer(
            name="smb2",
            display_name="Server Message Block v1 (Legacy SMB)",
            summary=info,
            byte_offset=offset,
            byte_length=end - offset,
            fields=(
                ProtocolField("smb.version", "SMB Version", "1 (Legacy)", 1, smb_off, 4,
                              "Legacy SMBv1 is disabled by default on Windows 10/11 due to security risks."),
            ),
        )
        return layer, info, meta

    if sig == b"\xfeSMB" and end - smb_off >= 32:
        status, cmd = struct.unpack_from("<IH", raw, smb_off + 8)
        flags = struct.unpack_from("<I", raw, smb_off + 16)[0]
        msg_id = struct.unpack_from("<Q", raw, smb_off + 24)[0]
        is_resp = bool(flags & 0x00000001)
        cmd_name = SMB2_CMDS.get(cmd, f"Cmd 0x{cmd:04x}")
        status_name = SMB2_STATUSES.get(status, f"0x{status:08X}")
        if is_resp:
            info = f"SMB2 {cmd_name} Response, {status_name}"
        else:
            info = f"SMB2 {cmd_name} Request (MsgId={msg_id})"
        meta = {
            "smb.version": 2,
            "smb2.cmd": cmd_name,
            "smb2.nt_status": status_name if is_resp else "STATUS_SUCCESS",
            "smb2.msg_id": msg_id,
            "smb2.is_response": is_resp,
        }
        fields = (
            ProtocolField("smb2.cmd", "Command", f"{cmd_name} (0x{cmd:04x})", cmd_name,
                          smb_off + 12, 2, "SMB2/3 file-sharing operation."),
            ProtocolField("smb2.nt_status", "NT Status", status_name, status_name,
                          smb_off + 8, 4, "Result code of the SMB2 file operation."),
            ProtocolField("smb2.msg_id", "Message ID", str(msg_id), msg_id,
                          smb_off + 24, 8, "Matches SMB2 responses to their requests."),
        )
        layer = ProtocolLayer(
            name="smb2",
            display_name="Server Message Block v2/v3 (SMB2)",
            summary=info,
            byte_offset=offset,
            byte_length=end - offset,
            fields=fields,
        )
        return layer, info, meta

    return None, "", {}


def dissect_quic(raw: bytes, offset: int, end: int) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect QUIC (HTTP/3) Long & Short headers on UDP 443."""
    if end - offset < 6:
        return None, "", {}
    first = raw[offset]
    is_long = bool(first & 0x80)
    if is_long:
        ver = struct.unpack_from("!I", raw, offset + 1)[0]
        pkt_type = (first >> 4) & 0x03
        tname = {0: "Initial", 1: "0-RTT", 2: "Handshake", 3: "Retry"}.get(pkt_type, "Long")
        info = f"QUIC {tname} (v=0x{ver:08x}, Len={end - offset})"
    else:
        info = f"QUIC Protected Payload (Short Header, Len={end - offset})"
    layer = ProtocolLayer(
        name="quic",
        display_name="QUIC (HTTP/3 Encrypted UDP)",
        summary=info,
        byte_offset=offset,
        byte_length=end - offset,
        fields=(
            ProtocolField("quic.header_form", "Header Form", "Long" if is_long else "Short",
                          is_long, offset, 1, "Long header is used for QUIC handshake; Short for encrypted data."),
        ),
    )
    return layer, info, {"quic": True}


def dissect_ssdp(raw: bytes, offset: int, end: int) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect SSDP / UPnP discovery packets on UDP 1900."""
    text = raw[offset:end].decode("latin-1", errors="replace")
    first_line = text.splitlines()[0].strip() if text else "SSDP"
    info = f"SSDP {first_line[:80]}"
    layer = ProtocolLayer(
        name="ssdp",
        display_name="Simple Service Discovery Protocol (SSDP / UPnP)",
        summary=info,
        byte_offset=offset,
        byte_length=end - offset,
        fields=(
            ProtocolField("ssdp.summary", "Summary", first_line[:120], first_line, offset,
                          min(len(first_line), end - offset), "UPnP/LAN device discovery announcement or search."),
        ),
    )
    return layer, info, {"ssdp": True}


def dissect_stun(raw: bytes, offset: int, end: int) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect STUN / TURN (RFC 5389) used by Discord, WebRTC, and online gaming NAT traversal."""
    if end - offset < 20:
        return None, "", {}
    msg_type, msg_len, cookie = struct.unpack_from("!HHI", raw, offset)
    if cookie != 0x2112A442:
        return None, "", {}
    type_names = {
        0x0001: "Binding Request",
        0x0101: "Binding Success Response",
        0x0111: "Binding Error Response",
        0x0003: "Allocate Request (TURN)",
        0x0103: "Allocate Success Response (TURN)",
    }
    tname = type_names.get(msg_type, f"Type 0x{msg_type:04x}")
    mapped_str = ""
    pos = offset + 20
    attr_end = min(end, offset + 20 + msg_len)
    while pos + 4 <= attr_end:
        atype, alen = struct.unpack_from("!HH", raw, pos)
        pos += 4
        if pos + alen > attr_end:
            break
        if atype == 0x0020 and alen >= 8 and raw[pos + 1] == 0x01:  # XOR-MAPPED-ADDRESS IPv4
            xport = struct.unpack_from("!H", raw, pos + 2)[0] ^ 0x2112
            xip = struct.unpack_from("!I", raw, pos + 4)[0] ^ 0x2112A442
            mapped_str = f"{socket.inet_ntoa(struct.pack('!I', xip))}:{xport}"
        pad = (4 - (alen % 4)) % 4
        pos += alen + pad

    info = f"STUN {tname}" + (f" (Mapped: {mapped_str})" if mapped_str else "")
    fields = [
        ProtocolField("stun.type", "Message Type", f"{tname} (0x{msg_type:04x})", msg_type, offset, 2,
                      "STUN NAT-traversal message used by Discord/WebRTC/gaming."),
    ]
    if mapped_str:
        fields.append(
            ProtocolField("stun.mapped", "XOR-Mapped Public Address", mapped_str, mapped_str, offset + 20,
                          max(1, end - offset - 20), "Public IP:port seen by the STUN server through your router NAT.")
        )
    layer = ProtocolLayer("stun", "Session Traversal Utilities for NAT (STUN)", info, offset, end - offset, tuple(fields))
    return layer, info, {"stun.type": tname, "stun.mapped": mapped_str}


def dissect_ntp(raw: bytes, offset: int, end: int) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect Network Time Protocol (NTP, UDP 123)."""
    if end - offset < 48:
        return None, "", {}
    li_vn_mode = raw[offset]
    ver = (li_vn_mode >> 3) & 0x07
    mode = li_vn_mode & 0x07
    stratum = raw[offset + 1]
    mode_name = {3: "Client", 4: "Server", 5: "Broadcast"}.get(mode, f"Mode {mode}")
    info = f"NTPv{ver} {mode_name} (Stratum {stratum})"
    fields = (
        ProtocolField("ntp.version", "Version", f"NTPv{ver}", ver, offset, 1, "NTP protocol version."),
        ProtocolField("ntp.mode", "Mode", mode_name, mode, offset, 1, "Client request vs time Server reply."),
        ProtocolField("ntp.stratum", "Stratum", str(stratum), stratum, offset + 1, 1,
                      "Distance from reference atomic clock (1 = primary, 2-15 = synced, 0 = unsynced)."),
    )
    layer = ProtocolLayer("ntp", "Network Time Protocol (NTP)", info, offset, end - offset, fields)
    return layer, info, {"ntp.stratum": stratum, "ntp.mode": mode_name}


def dissect_wireguard(raw: bytes, offset: int, end: int) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect WireGuard VPN packets (UDP 51820)."""
    if end - offset < 4:
        return None, "", {}
    mtype = raw[offset]
    if mtype not in (1, 2, 3, 4) or raw[offset + 1 : offset + 4] != b"\x00\x00\x00":
        return None, "", {}
    names = {1: "Handshake Initiation", 2: "Handshake Response", 3: "Cookie Reply", 4: "Transport Data"}
    tname = names[mtype]
    info = f"WireGuard {tname} ({end - offset} bytes)"
    layer = ProtocolLayer(
        "wireguard",
        "WireGuard VPN",
        info,
        offset,
        end - offset,
        (
            ProtocolField("wg.type", "Message Type", f"{tname} ({mtype})", mtype, offset, 4,
                          "WireGuard VPN handshake or encrypted tunnel data packet."),
        ),
    )
    return layer, info, {"wg.type": tname}


def dissect_igmp(raw: bytes, offset: int, end: int) -> tuple[Optional[ProtocolLayer], str, dict[str, Any]]:
    """Dissect IGMPv2/v3 multicast group management (IP proto 2)."""
    if end - offset < 8:
        return None, "", {}
    mtype = raw[offset]
    grp = socket.inet_ntoa(raw[offset + 4 : offset + 8])
    names = {
        0x11: "Membership Query",
        0x16: "v2 Membership Report (Join)",
        0x17: "v2 Leave Group",
        0x22: "v3 Membership Report",
    }
    tname = names.get(mtype, f"Type 0x{mtype:02x}")
    info = f"IGMP {tname}" + (f" ({grp})" if grp != "0.0.0.0" else "")
    layer = ProtocolLayer(
        "igmp",
        "Internet Group Management Protocol (IGMP)",
        info,
        offset,
        end - offset,
        (
            ProtocolField("igmp.type", "Type", tname, mtype, offset, 1, "Multicast group join/leave/query message."),
            ProtocolField("igmp.group", "Multicast Group", grp, grp, offset + 4, 4, "Multicast group IPv4 address."),
        ),
    )
    return layer, info, {"igmp.type": tname, "igmp.group": grp}
