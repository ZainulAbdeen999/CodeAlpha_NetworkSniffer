# LinkedIn Post + Video Script — Basic Network Sniffer

## Post draft

> 🔐 **CodeAlpha Cyber Security Internship — Task 1: Basic Network Sniffer** 🐍
>
> I built a Python network packet sniffer using **Scapy** as part of my CodeAlpha
> Cyber Security internship.
>
> What it does:
> ✅ Captures live network packets (interface list, BPF filters, PCAP export)
> ✅ Dissects Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP, DNS, HTTP, TLS (incl. SNI) and SSH
> ✅ Shows source/destination IPs, ports, TCP flags, payload hex + ASCII dumps
> ✅ Live protocol statistics — protocol mix, top talkers, conversations and ports
> ✅ Offline PCAP analysis + a safe built-in demo capture (no Npcap needed)
> ✅ 23 automated tests passing
>
> 📂 GitHub: <https://github.com/ZainulAbdeen999/CodeAlpha_NetworkSniffer>
>
> Thank you @CodeAlpha for this opportunity!
> #CodeAlpha #CyberSecurity #Python #Scapy #NetworkSecurity #Internship

## 3-minute video script

1. **Intro (0:00–0:20)** — "Hi, I'm Zain ul Abdeen. This is my CodeAlpha Cyber
   Security Task 1 — a Basic Network Sniffer built with Python and Scapy."
2. **Why (0:20–0:40)** — "Every web request is wrapped in layers — Ethernet,
   IP, TCP, HTTP. This tool copies packets, unwraps those layers and shows us
   what is really on the wire."
3. **Demo (0:40–2:00)**
   - `python sniffer.py --help` — show modes and options.
   - `python sniffer.py --demo --verbose` — point out ARP, DNS, TCP handshake,
     HTTP GET, TLS ClientHello SNI `example.com`, ICMP ping, SSH banner.
   - `python sniffer.py --read samples/demo_capture.pcap --payload --count 12`
     — show the hex + ASCII dump and state that plain HTTP is readable while TLS
     data is encrypted.
   - Show the summary: protocol mix, top talkers, top ports.
   - Mention `--list` / live capture with Npcap or Linux root and `--write`/`--json`.
4. **Code & tests (2:00–2:30)** — open `netsniff/dissector.py` and show
   `analyze_packet`; mention `python -m unittest discover -s tests -v` → 23 tests OK.
5. **Outro (2:30–2:50)** — "Source code is on GitHub under
   CodeAlpha_NetworkSniffer. I captured only synthetic traffic — always only
   sniff networks you own or have permission to test. Thanks for watching!"
