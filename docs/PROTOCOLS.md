# Network Protocols — a quick field guide

This guide accompanies the CodeAlpha Network Sniffer. It explains how data
moves through the network, how each packet is wrapped in layers, and what the
19 packets in the built-in demo capture show.

## 1. How data flows: encapsulation

When your browser opens `http://neverssl.com`, it does not send a "web request"
over the wire. The request is wrapped in layers, each with its own job:

```
Application   HTTP request:  GET /index.html  Host: neverssl.com
Transport     TCP header:    src port 49812 -> dst port 80, flags, seq/ack
Network       IPv4 header:   192.168.1.100 -> 34.107.221.82, TTL 64
Data link     Ethernet frame: MAC addresses + EtherType 0x0800 (IPv4)
Physical      bits on the wire
```

Each receiving device unwraps only its own layer:

- The **switch** reads Ethernet MAC addresses.
- The **router** strips the Ethernet header, looks at the IP destination and
  forwards the packet; it never looks inside TCP/HTTP.
- The **web server** reads the TCP port (80 → web service), reassembles the
  stream and passes the HTTP request to the web server.

The sniffer sits beside all of this and copies every frame it can see
("promiscuous mode" on old hubs or a switch SPAN/mirror port), then shows the
layers so you can see exactly how they fit together.

## 2. The layers and their fields

### Ethernet (Layer 2)
- **Destination / source MAC** — hardware addresses of the next hop (not the
  final server, unless it is on the same LAN).
- **EtherType** — what is inside: `0x0800` IPv4, `0x86DD` IPv6, `0x0806` ARP.

### ARP (helps Ethernet find an IP)
Devices know IP addresses, switches know MAC addresses. When the client wants
to send to `192.168.1.1` it broadcasts:

> "Who has 192.168.1.1? Tell 192.168.1.100"

The gateway replies with its MAC:

> "192.168.1.1 is at f0:9f:c2:12:34:56"

The sniffer shows both as `ARP` frames and includes the question/answer in the
summary.

### IPv4 / IPv6 (Layer 3)
- **Source / destination IP** — end-to-end addresses, unchanged by routers.
- **TTL / hop limit** — how many routers the packet may cross; decremented at
  each hop to stop routing loops.
- **Protocol / next header** — 6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6.

### TCP (Layer 4 — reliable, connection-oriented)
- **Ports** — which service: 80 HTTP, 443 HTTPS/QUIC, 22 SSH, 53 DNS (TCP).
- **Flags** — connection control:
  - `SYN` starts a connection (client → server)
  - `SYN,ACK` server agrees
  - `ACK` confirms; carried by almost every later packet
  - `PSH,ACK` data is pushed to the application
  - `FIN,ACK` / `RST` close or abort the connection
- **Sequence/acknowledgement numbers** — TCP reassembles lost or reordered
  packets. The sniffer shows flags and payload preview, not full stream
  reassembly.

### UDP (Layer 4 — fast, connectionless)
No handshake and no delivery guarantee. Used for DNS, DHCP, QUIC, VoIP, media
streams and syslog. The sniffer shows ports and the payload preview.

### ICMP (network diagnostics)
Used by `ping` and error reporting. **Echo request** (type 8) and **echo reply**
(type 0) carry an identifier and sequence number so `ping` can match responses.

### DNS (application, usually UDP port 53)
Translates a name into an address:
- Query: `Standard query A neverssl.com`
- Response: `Standard query response A neverssl.com -> 34.107.221.82`

### HTTP (application, typically TCP 80)
Text-based:
```
GET /index.html HTTP/1.1
Host: neverssl.com
```
Everything — request, URL, cookies, forms — is readable on the wire unless
HTTPS is used.

### TLS (application, typically TCP 443)
Encrypts HTTP. The **ClientHello** still travels in clear because the client
must announce which server it wants and which cipher suites it supports. The
**SNI (Server Name Indication)** extension is the hostname, e.g.
`example.com`, which the sniffer extracts. After the handshake, records are
`ApplicationData` and are encrypted.

### SSH (application, TCP 22)
The server usually sends its software banner first, e.g.
`SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`. Useful for inventory; the session
itself is encrypted.

## 3. Walkthrough of the demo capture

The `--demo` capture simulates one host (`192.168.1.100`) on a LAN with gateway
`192.168.1.1`:

| # | Packet | What it demonstrates |
|---|---|---|
| 1–2 | ARP request/reply | Layer 2 address resolution before any IP traffic |
| 3–4 | DNS query/response | Name `neverssl.com` resolved to `34.107.221.82` |
| 5–7 | TCP 3-way handshake | `SYN` → `SYN,ACK` → `ACK` on port 80 |
| 8–9 | HTTP request/response | Plain-text payload is visible; `--payload` dumps it in hex |
| 10 | TCP `FIN,ACK` | Closing the connection |
| 11–13 | TLS ClientHello / ServerHello / ApplicationData | SNI `example.com` is visible, app data is opaque |
| 14–15 | ICMP echo request/reply | `ping 8.8.8.8` |
| 16–18 | TCP handshake + SSH banner | Port 22 service identification |
| 19 | UDP syslog-style datagram | Connectionless payload on port 514 |

## 4. Try it on a real capture

```bash
python sniffer.py --demo --verbose
python sniffer.py --make-sample samples/demo_capture.pcap
python sniffer.py --read samples/demo_capture.pcap --payload --count 12
```

With Npcap on Windows (or root + libpcap on Linux/macOS):

```bash
python sniffer.py --list
python sniffer.py --iface "Wi-Fi" --count 20 --verbose
python sniffer.py --iface "Wi-Fi" --count 100 --filter "tcp port 80 or dns" --write http_and_dns.pcap
```

Remember: only capture your own network or a network you have permission to
analyse.
