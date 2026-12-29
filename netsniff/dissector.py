"""Packet dissection and protocol analysis.

Every captured frame is turned into a flat :class:`PacketInfo` record.  The
dissector deliberately works on Scapy's parsed layers so the program shows
*where* each value lives in the protocol stack:

    Ethernet -> ARP
    Ethernet -> IPv4 -> ICMP
    Ethernet -> IPv4 -> UDP  -> DNS
    Ethernet -> IPv4 -> TCP  -> HTTP / TLS / SSH
    Ethernet -> IPv6 -> TCP  -> ...

Wi-Fi / VLAN / IPv6 support is best-effort: the goal is a clear learning tool
for the classic protocols, not a replacement for Wireshark.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field, asdict
from typing import Any

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw


# ---------------------------------------------------------------------------
# Lookup tables
# ---------------------------------------------------------------------------

DNS_TYPES = {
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

ICMP_NAMES = {
    0: "Echo reply",
    3: "Destination unreachable",
    5: "Redirect",
    8: "Echo request",
    9: "Router advertisement",
    10: "Router solicitation",
    11: "Time exceeded",
    12: "Parameter problem",
    13: "Timestamp request",
    14: "Timestamp reply",
}

HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
)

# Display order follows the usual Wireshark style (FIN, SYN, RST, PSH, ACK...).
TCP_FLAG_BITS = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)

TLS_CONTENT_TYPES = {
    0x14: "ChangeCipherSpec",
    0x15: "Alert",
    0x16: "Handshake",
    0x17: "ApplicationData",
    0x18: "Heartbeat",
}


# ---------------------------------------------------------------------------
# Packet record
# ---------------------------------------------------------------------------

@dataclass
class PacketInfo:
    """Flat description of one frame, ready for display or JSON export."""

    number: int
    timestamp: float
    length: int

    src_mac: str = ""
    dst_mac: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    protocol: str = "OTHER"
    layer_stack: list[str] = field(default_factory=list)

    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str = ""
    icmp_type: str = ""
    ttl: int | None = None

    dns_query: str = ""
    dns_type: str = ""
    dns_answer: str = ""

    http_method: str = ""
    http_host: str = ""
    http_path: str = ""
    http_status: str = ""

    tls_sni: str = ""

    payload: bytes = b""
    payload_preview: str = ""
    summary: str = ""

    def to_dict(self, include_payload: bool = True) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary (raw bytes become hex)."""
        data = {k: v for k, v in asdict(self).items() if k != "payload"}
        data["payload_length"] = len(self.payload)
        if include_payload and self.payload:
            data["payload_hex"] = self.payload.hex()
        return data

    @property
    def src_endpoint(self) -> str:
        return _endpoint(self.src_ip or self.src_mac, self.src_port)

    @property
    def dst_endpoint(self) -> str:
        return _endpoint(self.dst_ip or self.dst_mac, self.dst_port)


def _endpoint(host: str, port: int | None) -> str:
    if not host:
        return "?"
    if port is None:
        return host
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"  # IPv6
    return f"{host}:{port}"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def tcp_flags_str(flags: int) -> str:
    """Convert Scapy's TCP flag bitmask into ``SYN,ACK`` style text."""
    names = [name for bit, name in TCP_FLAG_BITS if int(flags) & bit]
    return ",".join(names) if names else "NONE"


def preview_payload(payload: bytes, limit: int = 110) -> str:
    """Make a payload safe for a one-line terminal summary.

    Printable ASCII is kept, tabs/newlines become spaces and every other byte
    becomes ``.``.  Long payloads are truncated with an ellipsis.
    """
    if not payload:
        return ""
    out: list[str] = []
    for byte in payload[:limit]:
        if 32 <= byte < 127:
            out.append(chr(byte))
        elif byte in (9, 10, 13):
            out.append(" ")
        else:
            out.append(".")
    text = " ".join("".join(out).split())
    if len(payload) > limit:
        text += "..."
    return text


def format_hexdump(data: bytes, limit: int | None = None) -> str:
    """Classic ``offset  hex bytes  ascii`` dump, e.g. for ``--payload``."""
    if not data:
        return ""
    shown = data if limit is None else data[:limit]
    lines: list[str] = []
    for offset in range(0, len(shown), 16):
        chunk = shown[offset : offset + 16]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{left:<23}  {right:<23}"
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part}  {ascii_part}")
    if limit is not None and len(data) > limit:
        lines.append(f"... {len(data) - limit} more byte(s) not shown")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Application protocol parsers
# ---------------------------------------------------------------------------

def parse_http(payload: bytes) -> dict[str, Any] | None:
    """Parse an HTTP request or response if the payload looks like one."""
    if not payload:
        return None
    try:
        head = payload.split(b"\r\n\r\n", 1)[0]
        lines = head.split(b"\r\n")
    except Exception:
        return None
    first = lines[0]
    is_request = first.startswith(HTTP_METHODS)
    is_response = first.startswith(b"HTTP/")
    if not (is_request or is_response):
        return None

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" in line:
            key, value = line.split(b":", 1)
            try:
                headers[key.strip().decode("latin-1").lower()] = (
                    value.strip().decode("latin-1")
                )
            except Exception:
                continue

    first_line = first.decode("latin-1", "replace")
    result: dict[str, Any] = {
        "kind": "request" if is_request else "response",
        "first_line": first_line,
        "headers": headers,
        "method": "",
        "path": "",
        "version": "",
        "status": "",
    }
    parts = first_line.split(" ", 2)
    if is_request:
        result["method"] = parts[0] if len(parts) > 0 else ""
        result["path"] = parts[1] if len(parts) > 1 else ""
        result["version"] = parts[2] if len(parts) > 2 else ""
    else:
        result["version"] = parts[0] if len(parts) > 0 else ""
        result["status"] = " ".join(parts[1:]).strip() if len(parts) > 1 else ""
    return result


def looks_like_tls(payload: bytes) -> bool:
    """True for the first bytes of a TLS/SSL record on TCP."""
    return (
        len(payload) >= 5
        and payload[0] in TLS_CONTENT_TYPES
        and payload[1] == 0x03
        and payload[2] <= 0x04
    )


def parse_tls_sni(payload: bytes) -> str | None:
    """Extract the Server Name Indication from a TLS ClientHello record.

    Implemented directly from RFC 8446 so we do not depend on Scapy's optional
    TLS layer (which pulls in heavy crypto dependencies).

    TLS record:  type(1) version(2) length(2)  |  handshake:
    type=0x01(1) length(3) version(2) random(32) session_id ...
    """
    try:
        if len(payload) < 5 + 4:
            return None
        if payload[0] != 0x16 or payload[1] != 0x03:
            return None
        if payload[5] != 0x01:  # ClientHello
            return None
        idx = 5 + 4 + 2 + 32  # record header + handshake header + version + random

        if idx + 1 > len(payload):
            return None
        session_len = payload[idx]
        idx += 1 + session_len

        if idx + 2 > len(payload):
            return None
        cipher_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2 + cipher_len

        if idx + 1 > len(payload):
            return None
        compression_len = payload[idx]
        idx += 1 + compression_len

        if idx + 2 > len(payload):
            return None
        extensions_total = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        end = min(len(payload), idx + extensions_total)

        while idx + 4 <= end:
            ext_type = struct.unpack("!H", payload[idx : idx + 2])[0]
            ext_len = struct.unpack("!H", payload[idx + 2 : idx + 4])[0]
            idx += 4
            ext_data = payload[idx : idx + ext_len]
            idx += ext_len
            if ext_type == 0x0000 and len(ext_data) >= 5:
                # server_name_list length(2) name_type(1) name_length(2) name
                name_len = struct.unpack("!H", ext_data[3:5])[0]
                raw_name = ext_data[5 : 5 + name_len]
                if raw_name:
                    return raw_name.decode("ascii", "replace")
        return None
    except Exception:
        return None


def tls_summary(payload: bytes) -> str:
    """Human summary for a TLS record."""
    kind = TLS_CONTENT_TYPES.get(payload[0], "Record") if payload else "Record"
    if payload and payload[0] == 0x16 and len(payload) > 5 and payload[5] == 0x01:
        sni = parse_tls_sni(payload)
        return "TLS ClientHello" + (f" | SNI: {sni}" if sni else "")
    return f"TLS {kind} ({len(payload)} bytes)"


def _decode_qname(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace").rstrip(".")
    return str(value).rstrip(".")


# ---------------------------------------------------------------------------
# Main dissector
# ---------------------------------------------------------------------------

def analyze_packet(pkt: Any, number: int = 0, timestamp: float | None = None) -> PacketInfo:
    """Analyse a single Scapy packet and return a :class:`PacketInfo`."""
    when = timestamp
    if when is None:
        when = float(getattr(pkt, "time", 0.0) or 0.0)
    info = PacketInfo(number=number, timestamp=float(when), length=len(pkt))
    layers = info.layer_stack

    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        info.src_mac = str(eth.src)
        info.dst_mac = str(eth.dst)
        layers.append("Ethernet")

    # ---- Layer 2: ARP -----------------------------------------------------
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        info.protocol = "ARP"
        layers.append("ARP")
        info.src_ip = str(arp.psrc)
        info.dst_ip = str(arp.pdst)
        info.src_mac = str(arp.hwsrc) or info.src_mac
        info.dst_mac = str(arp.hwdst) or info.dst_mac
        op = int(arp.op)
        if op == 1:
            info.summary = f"Who has {arp.pdst}? Tell {arp.psrc}"
        elif op == 2:
            info.summary = f"{arp.psrc} is at {arp.hwsrc}"
        else:
            info.summary = f"ARP operation {op}"
        return info

    # ---- Layer 3: IPv4 / IPv6 --------------------------------------------
    ip_layer = None
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        info.src_ip = str(ip_layer.src)
        info.dst_ip = str(ip_layer.dst)
        info.ttl = int(ip_layer.ttl)
        layers.append("IPv4")
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]
        info.src_ip = str(ip_layer.src)
        info.dst_ip = str(ip_layer.dst)
        info.ttl = int(ip_layer.hlim)
        layers.append("IPv6")

    if ip_layer is None:
        info.protocol = "OTHER"
        if "Ethernet" in layers:
            info.summary = f"EtherType 0x{int(pkt[Ether].type):04x} ({info.length} bytes)"
        else:
            info.summary = f"{info.length} byte frame"
        return info

    # ---- Layer 4 + application: ICMP --------------------------------------
    if pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        info.protocol = "ICMP"
        layers.append("ICMP")
        icmp_type = int(icmp.type)
        if icmp_type in (0, 8):
            kind = "reply" if icmp_type == 0 else "request"
            info.icmp_type = f"echo-{kind}"
            info.summary = f"Echo (ping) {kind} id={icmp.id} seq={icmp.seq}"
        else:
            info.icmp_type = f"type-{icmp_type}"
            label = ICMP_NAMES.get(icmp_type, "ICMP")
            info.summary = f"{label} (type={icmp_type}, code={int(icmp.code)})"
        return info

    # ---- Layer 4: TCP ------------------------------------------------------
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        info.src_port = int(tcp.sport)
        info.dst_port = int(tcp.dport)
        info.tcp_flags = tcp_flags_str(int(tcp.flags))
        layers.append("TCP")

        payload = bytes(tcp.payload) if tcp.payload is not None else b""
        info.payload = payload
        info.payload_preview = preview_payload(payload)

        http = parse_http(payload)
        if http is not None:
            info.protocol = "HTTP"
            layers.append("HTTP")
            if http["kind"] == "request":
                info.http_method = http["method"]
                info.http_path = http["path"]
                info.http_host = http["headers"].get("host", "")
                host_part = f" | Host: {info.http_host}" if info.http_host else ""
                info.summary = f"{http['method']} {info.http_path}{host_part}"
            else:
                info.http_status = http["status"]
                info.summary = http["first_line"]
        elif payload.startswith(b"SSH-"):
            info.protocol = "SSH"
            layers.append("SSH")
            banner = payload.split(b"\r\n", 1)[0].decode("ascii", "replace")
            info.summary = f"SSH banner: {banner}"
        elif looks_like_tls(payload):
            info.protocol = "TLS"
            layers.append("TLS")
            sni = parse_tls_sni(payload)
            info.tls_sni = sni or ""
            info.summary = tls_summary(payload)
        else:
            info.protocol = "TCP"
            extra = f" | {info.payload_preview}" if info.payload_preview else ""
            info.summary = f"[{info.tcp_flags or 'NONE'}]{extra}"
        return info

    # ---- Layer 4 + application: UDP / DNS ---------------------------------
    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        info.src_port = int(udp.sport)
        info.dst_port = int(udp.dport)
        layers.append("UDP")

        payload = bytes(udp.payload) if udp.payload is not None else b""
        info.payload = payload
        info.payload_preview = preview_payload(payload)

        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            info.protocol = "DNS"
            layers.append("DNS")
            qname = ""
            qtype = ""
            if dns.qd is not None:
                q = dns.qd
                try:
                    q = q[0] if isinstance(q, list) else q
                    qname = _decode_qname(getattr(q, "qname", ""))
                    qtype = DNS_TYPES.get(int(getattr(q, "qtype", 0)), str(getattr(q, "qtype", "")))
                except Exception:
                    pass
            info.dns_query = qname
            info.dns_type = qtype

            if int(dns.qr) == 0:
                info.summary = f"Standard query {qtype} {qname}".strip()
            else:
                answer = ""
                try:
                    answers = dns.an
                    if answers is not None:
                        first = answers[0] if isinstance(answers, list) else answers
                        answer = str(getattr(first, "rdata", ""))
                except Exception:
                    answer = ""
                info.dns_answer = answer
                info.summary = f"Standard query response {qtype} {qname}".strip()
                if answer:
                    info.summary += f" -> {answer}"
        else:
            info.protocol = "UDP"
            if info.payload_preview:
                info.summary = f"UDP payload ({len(payload)} bytes) | {info.payload_preview}"
            else:
                info.summary = f"UDP datagram ({len(payload)} bytes)"
        return info

    # ---- IPv6 ICMPv6 fallback (type/code are the first two bytes) ---------
    if pkt.haslayer(IPv6):
        try:
            raw_ip = bytes(ip_layer.payload)
            if raw_ip:
                info.protocol = "ICMPv6"
                layers.append("ICMPv6")
                type_byte = raw_ip[0]
                code_byte = raw_ip[1] if len(raw_ip) > 1 else 0
                label = {128: "Echo request", 129: "Echo reply"}.get(type_byte, f"Type {type_byte}")
                info.summary = f"ICMPv6 {label} (type={type_byte}, code={code_byte})"
                return info
        except Exception:
            pass

    # ---- Anything else inside IP (e.g. GRE, ESP) ---------------------------
    info.protocol = "IP"
    proto_num = getattr(ip_layer, "proto", getattr(ip_layer, "nh", None))
    info.summary = f"IP protocol {proto_num} ({info.length} bytes)"
    return info
