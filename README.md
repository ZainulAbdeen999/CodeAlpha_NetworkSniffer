# CodeAlpha — Basic Network Sniffer

> **CodeAlpha Cyber Security Internship — Task 1**
> A Python network packet sniffer that captures live traffic, dissects the
> protocol stack, and shows source/destination addresses, protocols and payloads
> in a clear, colourful terminal.

Built with **Python 3** and **Scapy** (with an optional **Colorama** dependency
for ANSI colours on Windows). No Npcap is required for offline PCAP analysis or
the built-in demo capture.

---

## What it does (PDF requirements → features)

| PDF requirement | How this project delivers it |
|---|---|
| Build a Python program to capture network traffic packets | `sniffer.py` — live capture with Scapy `sniff()` (`--iface`, `--count`, `--timeout`, `--filter`); can save to `.pcap` with `--write` |
| Analyze captured packets to understand their structure and content | `netsniff/dissector.py` turns every frame into a `PacketInfo` record and shows the layer stack (`Ethernet > IPv4 > TCP > HTTP`), MACs, IPs, ports, TTL, TCP flags, ICMP types, DNS answers, HTTP host/path, TLS SNI |
| Learn how data flows through the network and protocol basics | `docs/PROTOCOLS.md` walks through encapsulation, the demo capture and every packet in it; `--demo` provides a safe built-in trace |
| Use libraries like `scapy` or `socket` for packet capturing | Scapy is used for construction, parsing, live capture and PCAP I/O |
| Display useful information such as source/destination IPs, protocols and payloads | Per-packet line with src → dst, protocol, length and summary; `--verbose` details; `--payload` hex+ASCII dump; end-of-capture summary with protocol mix, top talkers, conversations and ports |

**Bonus features:** offline PCAP reader, PCAP writer, JSON report export
(`--json`), plain-text transcript (`--log`), interface lister (`--list`),
synthetic demo mode (`--demo`) that works without a network card or admin
rights, and a 23-case automated test suite.

---

## Quick start

```bash
# 1. Install dependencies (Python 3.10+ recommended; tested on 3.14)
python -m pip install -r requirements.txt

# 2. Run the built-in synthetic capture — no Npcap or admin needed
python sniffer.py --demo --verbose

# 3. Save a new sample capture and read it back
python sniffer.py --make-sample samples/demo_capture.pcap
python sniffer.py --read samples/demo_capture.pcap --payload

# 4. Live capture (see the Npcap note below)
python sniffer.py --list
python sniffer.py --iface "Wi-Fi" --count 25 --filter "tcp port 80"
python sniffer.py --count 100 --verbose --write my_capture.pcap --json report.json
```

### Windows live-capture setup (Npcap)

Live sniffing on Windows needs the [Npcap](https://npcap.com) driver
(installed with WinPcap API compatibility, and run the terminal as
Administrator). Without it you will see a friendly message explaining how to
install it — `--demo`, `--make-sample` and `--read` still work perfectly.

On Linux/macOS, live capture needs `libpcap` and typically `sudo` or
`setcap cap_net_raw,cap_net_admin=eip $(which python3)`.

---

## Usage & options

```
python sniffer.py --help
```

| Option | Description |
|---|---|
| `--demo` | Run the built-in 19-packet synthetic capture (safe, offline) |
| `--make-sample FILE` | Write the synthetic capture to a `.pcap` file and exit |
| `--read FILE` | Analyse packets from an existing `.pcap` / `.pcapng` file |
| `--write FILE` | Save processed packets to a `.pcap` file |
| `--list` | List available capture interfaces (name, description, MAC, IPs) |
| `--iface NAME\|INDEX` | Interface for live capture |
| `--count N` | Stop after N packets |
| `--timeout SEC` | Stop live capture after SEC seconds |
| `--filter "BPF"` | BPF filter for live capture (e.g. `"tcp port 443"`, `"udp"`, `"icmp"`) |
| `-v, --verbose` | Show layer stack, MACs, TTL, flags, ports, DNS/SNI and payload size |
| `--payload` | Print a hex + ASCII dump of each packet payload |
| `--max-bytes N` | Limit how many payload bytes are dumped (default 128) |
| `--json FILE` | Export full packet list + statistics as JSON |
| `--log FILE` | Write a plain-text (no ANSI colour) transcript |
| `--quiet` | Summary only (suppress banner and per-packet lines) |
| `--no-color` | Disable ANSI colours (also honours `NO_COLOR`) |

### Example output

```text
+--------------------------------------------------------------+
| CodeAlpha  |  Basic Network Sniffer                          |
| Mode: READ                                                   |
| reading samples/demo_capture.pcap                            |
+--------------------------------------------------------------+

[0008] 12:35:23.857  HTTP              192.168.1.100:49812 -> 34.107.221.82:80           len=180    GET /index.html | Host: neverssl.com
        layers: Ethernet > IPv4 > TCP > HTTP
        mac a4:4c:c8:74:8f:7e -> f0:9f:c2:12:34:56 | ttl/hop-limit 64 | tcp flags [PSH,ACK] | ports 49812 -> 80 | payload 126 byte(s)
...
======================== CAPTURE SUMMARY =========================
  Packets captured : 19
  Bytes on the wire: 1,631
  Capture duration : 2.600 s
  Average packet   : 85.8 bytes
  Packets / second : 7.31

  Protocol mix
    Protocol      Packets   Share  Distribution
    TCP                 6   31.6%  ######################
    TLS                 3   15.8%  ###########
    ARP                 2   10.5%  #######
    DNS                 2   10.5%  #######
    HTTP                2   10.5%  #######
    ICMP                2   10.5%  #######
    SSH                 1    5.3%  ####
    UDP                 1    5.3%  ####
...
```

The full captured output is in [`docs/sample_output.txt`](docs/sample_output.txt).

### Try the payload dump

```bash
python sniffer.py --read samples/demo_capture.pcap --payload --count 12
```

`--payload` adds a Wireshark-style hex + ASCII dump under each packet, e.g.:

```text
        0000  47 45 54 20 2f 69 6e 64  65 78 2e 68 74 6d 6c 20  GET /index.html
        0010  48 54 54 50 2f 31 2e 31  0d 0a 48 6f 73 74 3a 20  HTTP/1.1..Host:
```

---

## Protocols dissected

| Layer / protocol | What is shown |
|---|---|
| **Ethernet** | Source/destination MAC, EtherType |
| **ARP** | Request/reply, "Who has …? Tell …", MAC mapping |
| **IPv4 / IPv6** | Source/destination address, TTL / hop limit, transport protocol |
| **TCP** | Source/destination port, flags (`SYN,ACK`, `PSH,ACK`, `FIN,ACK`…), payload preview |
| **UDP** | Source/destination port, payload preview |
| **ICMP** | Echo request/reply (id, seq), error types |
| **DNS** | Query/response, record type, queried name, first answer |
| **HTTP** | Request method/path/Host, response status line |
| **TLS** | Record type (Handshake / ApplicationData), **SNI hostname** extracted from the ClientHello |
| **SSH** | Server banner (`SSH-2.0-OpenSSH_…`) |

See [`docs/PROTOCOLS.md`](docs/PROTOCOLS.md) for a beginner-friendly walkthrough
of how data is encapsulated and what each packet in the demo capture means.

---

## Project structure

```
CodeAlpha_NetworkSniffer/
├── sniffer.py                 # CLI entry point
├── requirements.txt           # scapy, colorama
├── netsniff/
│   ├── __init__.py
│   ├── dissector.py           # PacketInfo + protocol parsing (HTTP, DNS, TLS SNI, ICMP…)
│   ├── capture.py             # interface list, live sniff, PCAP read/write
│   ├── formatter.py           # banner, coloured packet lines, hexdump, summary
│   ├── stats.py               # CaptureStats (protocol mix, talkers, conversations)
│   └── sample_data.py         # synthetic 19-packet demo capture
├── samples/
│   └── demo_capture.pcap      # generated with `--make-sample`
├── tests/
│   └── test_sniffer.py        # 23 unit + CLI tests
└── docs/
    ├── PROTOCOLS.md           # protocol basics + demo trace walkthrough
    ├── sample_output.txt      # real terminal output
    └── LINKEDIN_POST.md       # draft LinkedIn post + 3-min video script
```

---

## Testing

```bash
python -m unittest discover -s tests -v
```

The suite covers ARP, DNS query/response, HTTP request/response, TLS ClientHello
SNI extraction, TLS application data, SSH banners, TCP flags, ICMP echo, UDP
payloads, non-IP frames, hex dump/preview helpers, statistics, the demo capture
pipeline, PCAP round-trip, JSON/log/PCAP export and CLI error handling.

---

## How it works (short version)

1. **Capture** — `--demo` builds packets with Scapy; `--read` streams a PCAP;
   live mode calls `scapy.sendrecv.sniff(prn=…)`.
2. **Dissect** — `analyze_packet()` inspects parsed Scapy layers and produces a
   flat `PacketInfo` (addresses, ports, protocol, payload, summary).
3. **Display** — `formatter.py` prints a colour-coded line, optional detail and
   hex dump. **Statistics** are accumulated in `CaptureStats` and rendered with
   ASCII bar charts at the end.
4. **Export** — processed packets are written to a PCAP file while streaming;
   summary + packets can be exported as JSON and the transcript as plain text.

---

## Limitations & notes

- BPF `--filter` is applied to live captures only (offline filtering would need
  libpcap; filter in Wireshark/tshark when reading a PCAP without Npcap).
- TLS payload contents are encrypted by design; only record metadata and the
  ClientHello SNI (sent in clear) are visible. HTTP show below is for plain HTTP.
- Fragmented packets / TCP streams are not reassembled (single-packet view).
- **Ethics:** capture only traffic on networks you own or have explicit written
  permission to test. This tool is for education and authorised troubleshooting.

---

## CodeAlpha PDF mapping

- **TASK 1: Basic Network Sniffer** — “Build a Python program to capture network
  traffic packets; analyze captured packets to understand their structure and
  content; learn how data flows through the network and the basics of
  protocols; use libraries like `scapy` or `socket`; display useful information
  such as source/destination IPs, protocols and payloads.”
- Completed as a standalone GitHub repository named `CodeAlpha_NetworkSniffer`.

---

## Author

**Zain ul Abdeen** — CodeAlpha Cyber Security Intern (M1)
Built for educational / authorised network analysis only.
