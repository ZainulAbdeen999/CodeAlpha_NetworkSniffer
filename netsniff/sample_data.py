"""Synthetic training capture used by ``--demo`` and ``--make-sample``.

Nothing here touches a real network: every frame is constructed in memory
with Scapy so the tool can be demonstrated (and tested) on any machine, even
one without Npcap or capture privileges.

The scenario is a short, realistic LAN session:

* the client ARPs for its gateway,
* resolves ``neverssl.com`` over DNS,
* performs a plain HTTP request (visible payload),
* opens a TLS connection with SNI ``example.com``,
* pings 8.8.8.8,
* starts an SSH session,
* sends one UDP syslog-style datagram.
"""

from __future__ import annotations

import struct
import time
from typing import Any

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

CLIENT_MAC = "a4:4c:c8:74:8f:7e"
GATEWAY_MAC = "f0:9f:c2:12:34:56"
SERVER_MAC = "f0:9f:c2:aa:bb:cc"
CLIENT_IP = "192.168.1.100"
GATEWAY_IP = "192.168.1.1"


def build_client_hello(sni: str = "example.com") -> bytes:
    """Build a minimal but valid TLS 1.2/1.3 ClientHello with an SNI."""
    host = sni.encode("ascii")

    # server_name extension (type 0x0000)
    entry = b"\x00" + struct.pack("!H", len(host)) + host  # name_type=host_name
    sni_list = struct.pack("!H", len(entry)) + entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    # supported_versions extension (0x002b): TLS 1.3 and TLS 1.2
    versions = b"\x04" + struct.pack("!HH", 0x0304, 0x0303)
    ext_versions = struct.pack("!HH", 0x002b, len(versions)) + versions

    # supported_groups extension (0x000a): x25519, secp256r1
    groups = b"\x00\x04\x00\x1d\x00\x17"
    ext_groups = struct.pack("!HH", 0x000a, len(groups)) + groups

    # signature_algorithms extension (0x000d)
    sigalgs = b"\x00\x04\x08\x04\x04\x03"
    ext_sigalgs = struct.pack("!HH", 0x000d, len(sigalgs)) + sigalgs

    extensions = ext_sni + ext_versions + ext_groups + ext_sigalgs

    body = b"\x03\x03" + bytes(range(32))  # legacy version + 32-byte random
    body += b"\x00"  # empty session id
    ciphers = struct.pack("!HHH", 0x1301, 0x1302, 0xC02F)
    body += struct.pack("!H", len(ciphers)) + ciphers
    body += b"\x01\x00"  # one compression method: null
    body += struct.pack("!H", len(extensions)) + extensions

    handshake = b"\x01" + len(body).to_bytes(3, "big") + body  # ClientHello
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def _build_tls_server_hello() -> bytes:
    """A short TLS ServerHello record (no certificate) for demo purposes."""
    body = b"\x03\x03" + bytes(reversed(range(32)))
    body += b"\x00"  # session id length
    body += b"\x13\x01"  # TLS_AES_128_GCM_SHA256
    body += b"\x00"  # compression
    # supported_versions extension choosing TLS 1.3
    ext = struct.pack("!HH", 0x002b, 2) + b"\x03\x04"
    body += struct.pack("!H", len(ext)) + ext
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body  # ServerHello
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def _stamp(pkt: Any, when: float) -> Any:
    pkt.time = when
    return pkt


def build_demo_packets(base_time: float | None = None) -> list[Any]:
    """Construct the synthetic demo capture (19 packets)."""
    t0 = time.time() if base_time is None else float(base_time)
    packets: list[Any] = []
    seq = 1000

    def add(pkt: Any, offset: float) -> None:
        nonlocal seq
        if hasattr(pkt, "seq") and pkt.haslayer(TCP):
            try:
                pkt[TCP].seq = seq
                seq += 1
            except Exception:
                pass
        packets.append(_stamp(pkt, t0 + offset))

    # 1-2. ARP: who has the gateway? / here is its MAC
    add(
        Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff")
        / ARP(
            op=1,
            hwsrc=CLIENT_MAC,
            psrc=CLIENT_IP,
            hwdst="00:00:00:00:00:00",
            pdst=GATEWAY_IP,
        ),
        0.00,
    )
    add(
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / ARP(
            op=2,
            hwsrc=GATEWAY_MAC,
            psrc=GATEWAY_IP,
            hwdst=CLIENT_MAC,
            pdst=CLIENT_IP,
        ),
        0.01,
    )

    # 3-4. DNS: query + response for neverssl.com
    dns_id = 0x1A2B
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT_IP, dst=GATEWAY_IP)
        / UDP(sport=52344, dport=53)
        / DNS(id=dns_id, rd=1, qd=DNSQR(qname="neverssl.com", qtype="A")),
        0.10,
    )
    add(
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / IP(src=GATEWAY_IP, dst=CLIENT_IP)
        / UDP(sport=53, dport=52344)
        / DNS(
            id=dns_id,
            qr=1,
            aa=0,
            rd=1,
            ra=1,
            qdcount=1,
            ancount=1,
            qd=DNSQR(qname="neverssl.com", qtype="A"),
            an=DNSRR(
                rrname="neverssl.com",
                type="A",
                ttl=300,
                rdata="34.107.221.82",
            ),
        ),
        0.13,
    )

    # 5-10. HTTP over TCP: handshake, request, response
    web_ip = "34.107.221.82"
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT_IP, dst=web_ip)
        / TCP(sport=49812, dport=80, flags="S"),
        0.20,
    )
    add(
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / IP(src=web_ip, dst=CLIENT_IP)
        / TCP(sport=80, dport=49812, flags="SA"),
        0.24,
    )
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT_IP, dst=web_ip)
        / TCP(sport=49812, dport=80, flags="A"),
        0.25,
    )
    http_request = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: neverssl.com\r\n"
        b"User-Agent: CodeAlpha-Sniffer-Demo/1.0\r\n"
        b"Accept: text/html\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT_IP, dst=web_ip)
        / TCP(sport=49812, dport=80, flags="PA", ack=1)
        / Raw(load=http_request),
        0.26,
    )
    body = b"<html><body><h1>It works!</h1><p>Plain HTTP is visible on the wire.</p></body></html>"
    http_response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx\r\n"
        b"Content-Type: text/html\r\n"
        + f"Content-Length: {len(body)}\r\n".encode()
        + b"Connection: close\r\n"
        + b"\r\n"
        + body
    )
    add(
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / IP(src=web_ip, dst=CLIENT_IP)
        / TCP(sport=80, dport=49812, flags="PA")
        / Raw(load=http_response),
        0.31,
    )
    add(
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / IP(src=web_ip, dst=CLIENT_IP)
        / TCP(sport=80, dport=49812, flags="FA"),
        0.32,
    )

    # 11-13. TLS 1.3 handshake + application data with SNI example.com
    tls_ip = "93.184.216.34"
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT_IP, dst=tls_ip)
        / TCP(sport=49813, dport=443, flags="PA")
        / Raw(load=build_client_hello("example.com")),
        0.80,
    )
    add(
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / IP(src=tls_ip, dst=CLIENT_IP)
        / TCP(sport=443, dport=49813, flags="PA")
        / Raw(load=_build_tls_server_hello()),
        0.86,
    )
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT_IP, dst=tls_ip)
        / TCP(sport=49813, dport=443, flags="PA")
        / Raw(load=b"\x17\x03\x03" + struct.pack("!H", 24) + bytes(range(24))),
        0.95,
    )

    # 14-15. ICMP echo request / reply
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT_IP, dst="8.8.8.8")
        / ICMP(type=8, id=1, seq=1),
        1.50,
    )
    add(
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / IP(src="8.8.8.8", dst=CLIENT_IP)
        / ICMP(type=0, id=1, seq=1),
        1.52,
    )

    # 16-18. SSH on port 22: TCP handshake + server banner
    ssh_ip = "192.168.1.50"
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT_IP, dst=ssh_ip)
        / TCP(sport=51234, dport=22, flags="S"),
        2.10,
    )
    add(
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / IP(src=ssh_ip, dst=CLIENT_IP)
        / TCP(sport=22, dport=51234, flags="SA"),
        2.11,
    )
    add(
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / IP(src=ssh_ip, dst=CLIENT_IP)
        / TCP(sport=22, dport=51234, flags="PA")
        / Raw(load=b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"),
        2.15,
    )

    # 19. UDP syslog-style datagram with a readable payload
    add(
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT_IP, dst="192.168.1.5")
        / UDP(sport=55110, dport=514)
        / Raw(load=b"<134>1 2026-01-15T10:30:00Z demo app - - - sample UDP payload"),
        2.60,
    )

    return packets
