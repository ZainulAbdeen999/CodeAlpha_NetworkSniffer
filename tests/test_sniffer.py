"""Unit + CLI tests for the CodeAlpha Basic Network Sniffer.

Run from the project root:

    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from netsniff.capture import iter_pcap, read_pcap, write_pcap
from netsniff.dissector import (
    analyze_packet,
    format_hexdump,
    parse_http,
    parse_tls_sni,
    preview_payload,
    tcp_flags_str,
)
from netsniff.formatter import format_packet, render_banner, render_stats, strip_ansi
from netsniff.sample_data import build_client_hello, build_demo_packets
from netsniff.stats import CaptureStats


class DissectorTests(unittest.TestCase):
    def test_arp_request(self):
        pkt = Ether(src="aa:bb:cc:dd:ee:ff", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=1, hwsrc="aa:bb:cc:dd:ee:ff", psrc="192.168.1.10", pdst="192.168.1.1"
        )
        info = analyze_packet(pkt, number=1)
        self.assertEqual(info.protocol, "ARP")
        self.assertEqual(info.src_ip, "192.168.1.10")
        self.assertEqual(info.dst_ip, "192.168.1.1")
        self.assertIn("Who has 192.168.1.1", info.summary)
        self.assertEqual(info.layer_stack, ["Ethernet", "ARP"])

    def test_dns_query_and_response(self):
        query = (
            IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=51000, dport=53)
            / DNS(id=7, rd=1, qd=DNSQR(qname="example.com", qtype="A"))
        )
        info = analyze_packet(query)
        self.assertEqual(info.protocol, "DNS")
        self.assertEqual(info.dns_query, "example.com")
        self.assertEqual(info.dns_type, "A")
        self.assertIn("Standard query A example.com", info.summary)

        response = (
            IP(src="8.8.8.8", dst="192.168.1.10")
            / UDP(sport=53, dport=51000)
            / DNS(
                id=7,
                qr=1,
                qd=DNSQR(qname="example.com", qtype="A"),
                an=DNSRR(rrname="example.com", type="A", rdata="93.184.216.34"),
            )
        )
        info = analyze_packet(response)
        self.assertEqual(info.protocol, "DNS")
        self.assertEqual(info.dns_answer, "93.184.216.34")
        self.assertIn("93.184.216.34", info.summary)

    def test_http_request_and_response(self):
        request = (
            IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=50000, dport=80, flags="PA")
            / Raw(load=b"GET /login?next=/ HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n")
        )
        info = analyze_packet(request)
        self.assertEqual(info.protocol, "HTTP")
        self.assertEqual(info.http_method, "GET")
        self.assertEqual(info.http_path, "/login?next=/")
        self.assertEqual(info.http_host, "example.com")
        self.assertIn("GET /login?next=/", info.summary)

        response = (
            IP(src="93.184.216.34", dst="192.168.1.10")
            / TCP(sport=80, dport=50000, flags="PA")
            / Raw(load=b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\nnope")
        )
        info = analyze_packet(response)
        self.assertEqual(info.protocol, "HTTP")
        self.assertEqual(info.http_status, "404 Not Found")

    def test_http_parser_negative(self):
        self.assertIsNone(parse_http(b"\x16\x03\x01\x00\x05hello"))
        self.assertIsNone(parse_http(b""))

    def test_tls_client_hello_sni(self):
        payload = build_client_hello("secure.example.org")
        self.assertEqual(parse_tls_sni(payload), "secure.example.org")
        pkt = (
            IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=50001, dport=443, flags="PA")
            / Raw(load=payload)
        )
        info = analyze_packet(pkt)
        self.assertEqual(info.protocol, "TLS")
        self.assertEqual(info.tls_sni, "secure.example.org")
        self.assertIn("ClientHello", info.summary)

    def test_tls_application_data(self):
        payload = b"\x17\x03\x03\x00\x04\xde\xad\xbe\xef"
        info = analyze_packet(
            IP(src="10.0.0.1", dst="10.0.0.2")
            / TCP(sport=44444, dport=443, flags="PA")
            / Raw(load=payload)
        )
        self.assertEqual(info.protocol, "TLS")
        self.assertIn("ApplicationData", info.summary)
        self.assertEqual(info.tls_sni, "")

    def test_ssh_banner(self):
        pkt = (
            IP(src="10.0.0.9", dst="10.0.0.10")
            / TCP(sport=22, dport=55555, flags="PA")
            / Raw(load=b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
        )
        info = analyze_packet(pkt)
        self.assertEqual(info.protocol, "SSH")
        self.assertIn("SSH-2.0-OpenSSH_9.6p1", info.summary)

    def test_tcp_flags_and_ports(self):
        pkt = (
            IP(src="10.0.0.1", dst="10.0.0.2")
            / TCP(sport=12345, dport=8080, flags="S")
        )
        info = analyze_packet(pkt)
        self.assertEqual(info.protocol, "TCP")
        self.assertEqual(info.tcp_flags, "SYN")
        self.assertEqual(info.src_port, 12345)
        self.assertEqual(info.dst_port, 8080)
        self.assertEqual(tcp_flags_str(0x12), "SYN,ACK")
        self.assertEqual(tcp_flags_str(0x18), "PSH,ACK")
        self.assertEqual(tcp_flags_str(0), "NONE")

    def test_icmp_echo(self):
        pkt = IP(src="192.168.1.10", dst="8.8.8.8") / ICMP(type=8, id=3, seq=5)
        info = analyze_packet(pkt)
        self.assertEqual(info.protocol, "ICMP")
        self.assertEqual(info.icmp_type, "echo-request")
        self.assertIn("Echo (ping) request id=3 seq=5", info.summary)

        reply = analyze_packet(IP(src="8.8.8.8", dst="192.168.1.10") / ICMP(type=0, id=3, seq=5))
        self.assertEqual(reply.icmp_type, "echo-reply")
        self.assertIn("reply", reply.summary)

    def test_generic_udp_payload(self):
        pkt = (
            IP(src="10.0.0.5", dst="10.0.0.6")
            / UDP(sport=4444, dport=514)
            / Raw(load=b"hello syslog world")
        )
        info = analyze_packet(pkt)
        self.assertEqual(info.protocol, "UDP")
        self.assertIn("hello syslog world", info.summary)
        self.assertEqual(info.payload, b"hello syslog world")

    def test_non_ip_frame(self):
        frame = Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb", type=0x88CC) / Raw(
            load=b"lldp-like bytes"
        )
        info = analyze_packet(frame)
        self.assertEqual(info.protocol, "OTHER")
        self.assertEqual(info.src_mac, "aa:aa:aa:aa:aa:aa")

    def test_helpers(self):
        self.assertEqual(preview_payload(b"GET / HTTP/1.1\r\nHost: x"), "GET / HTTP/1.1 Host: x")
        self.assertEqual(preview_payload(b"\x00\x01abc\xff"), "..abc.")
        self.assertEqual(preview_payload(b"abcdef", limit=3), "abc...")
        dump = format_hexdump(b"Hello, network!", limit=8)
        self.assertIn("48 65 6c 6c 6f 2c 20 6e", dump)
        self.assertIn("Hello, n", dump)
        self.assertIn("more byte(s) not shown", dump)
        self.assertEqual(format_hexdump(b""), "")


class StatsAndFormatterTests(unittest.TestCase):
    def test_demo_capture_summary(self):
        packets = build_demo_packets(base_time=1_700_000_000.0)
        self.assertGreaterEqual(len(packets), 15)
        stats = CaptureStats()
        infos = []
        for index, pkt in enumerate(packets, start=1):
            info = analyze_packet(pkt, number=index)
            infos.append(info)
            stats.add(info)

        protocols = set(stats.protocols)
        for expected in ("ARP", "DNS", "TCP", "HTTP", "TLS", "ICMP", "SSH", "UDP"):
            self.assertIn(expected, protocols, expected)

        self.assertEqual(stats.total_packets, len(packets))
        self.assertEqual(sum(stats.protocols.values()), stats.total_packets)
        self.assertEqual(stats.total_bytes, sum(len(p) for p in packets))
        self.assertGreater(stats.duration, 2.0)
        self.assertGreater(stats.avg_packet_size, 0)
        data = stats.to_dict()
        self.assertEqual(data["total_packets"], len(packets))
        json.dumps(data)  # must be JSON serialisable
        self.assertTrue(data["top_conversations"])
        self.assertTrue(data["top_destination_ports"])

        # HTTP and TLS details survive the pipeline
        http = [i for i in infos if i.protocol == "HTTP"]
        self.assertEqual(len(http), 2)
        self.assertEqual(http[0].http_method, "GET")
        tls = [i for i in infos if i.protocol == "TLS"]
        self.assertIn("example.com", tls[0].tls_sni)

    def test_format_packet_variants(self):
        packets = build_demo_packets(base_time=1_700_000_000.0)
        http = analyze_packet(packets[7], number=8, timestamp=1_700_000_000.26)
        plain = format_packet(http, color=False, verbose=True, show_payload=True, max_bytes=64)
        self.assertIn("HTTP", plain)
        self.assertIn("GET /index.html", plain)
        self.assertIn("layers:", plain)
        self.assertIn("0000", plain)  # hexdump offset
        colored = format_packet(http, color=True)
        self.assertIn("\x1b[", colored)
        self.assertEqual(strip_ansi(colored).count("HTTP"), 1)

        banner = render_banner("DEMO", "unit-test", color=False)
        self.assertIn("Basic Network Sniffer", banner)
        self.assertIn("DEMO", banner)

    def test_render_stats(self):
        stats = CaptureStats()
        for index, pkt in enumerate(build_demo_packets(base_time=1_700_000_000.0), start=1):
            stats.add(analyze_packet(pkt, number=index))
        text = render_stats(stats, color=False)
        self.assertIn("CAPTURE SUMMARY", text)
        self.assertIn("Protocol mix", text)
        self.assertIn("HTTP", text)
        self.assertIn("Top destination ports", text)
        self.assertEqual(strip_ansi(render_stats(stats, color=True)).count("CAPTURE SUMMARY"), 1)


class CaptureTests(unittest.TestCase):
    def test_pcap_roundtrip(self):
        packets = build_demo_packets(base_time=1_700_000_000.0)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "demo.pcap"
            count = write_pcap(path, packets)
            self.assertEqual(count, len(packets))
            self.assertTrue(path.exists())
            read_back = read_pcap(path)
            self.assertEqual(len(read_back), len(packets))
            # Scapy stores timestamps with microsecond precision
            self.assertAlmostEqual(float(read_back[0].time), 1_700_000_000.0, places=3)
            streamed = list(iter_pcap(path))
            self.assertEqual(len(streamed), len(packets))
            # The round-tripped packets still dissect the same way
            request = analyze_packet(read_back[7], number=8)
            self.assertEqual(request.protocol, "HTTP")
            self.assertEqual(request.http_host, "neverssl.com")
            self.assertEqual(request.http_method, "GET")
            response = analyze_packet(read_back[8], number=9)
            self.assertEqual(response.protocol, "HTTP")
            self.assertEqual(response.http_status, "200 OK")


class CliTests(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "sniffer.py"), *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=90,
        )

    def test_help_and_version(self):
        result = self._run("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Basic Network Sniffer", result.stdout)
        result = self._run("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn("sniffer.py", result.stdout)

    def test_list_interfaces(self):
        result = self._run("--list", "--no-color")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Available capture interfaces", result.stdout)

    def test_demo_json_log_and_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            log_path = Path(tmp) / "session.log"
            pcap_path = Path(tmp) / "saved.pcap"
            result = self._run(
                "--demo",
                "--verbose",
                "--payload",
                "--json",
                str(json_path),
                "--log",
                str(log_path),
                "--write",
                str(pcap_path),
                "--no-color",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("CAPTURE SUMMARY", result.stdout)
            self.assertIn("GET /index.html", result.stdout)
            self.assertIn("TLS ClientHello", result.stdout)
            self.assertIn("Who has 192.168.1.1", result.stdout)
            self.assertIn("sni", result.stdout)
            self.assertTrue(json_path.exists())
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["mode"], "demo")
            self.assertEqual(report["stats"]["total_packets"], len(report["packets"]))
            self.assertEqual(report["stats"]["protocols"]["HTTP"], 2)
            http_packets = [p for p in report["packets"] if p["protocol"] == "HTTP"]
            self.assertEqual(http_packets[0]["http_method"], "GET")
            self.assertTrue(http_packets[0]["payload_hex"])
            self.assertTrue(pcap_path.exists())
            self.assertEqual(len(read_pcap(pcap_path)), report["stats"]["total_packets"])
            self.assertTrue(log_path.exists())
            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("CAPTURE SUMMARY", log_text)
            self.assertNotIn("\x1b[", log_text)

    def test_demo_count_limit_and_quiet(self):
        result = self._run("--demo", "--count", "3", "--no-color")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[0003]", result.stdout)
        self.assertNotIn("[0004]", result.stdout)
        quiet = self._run("--demo", "--quiet", "--no-color")
        self.assertEqual(quiet.returncode, 0, quiet.stderr)
        self.assertNotIn("[0001]", quiet.stdout)
        self.assertIn("CAPTURE SUMMARY", quiet.stdout)

    def test_make_sample_and_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            pcap_path = Path(tmp) / "sample.pcap"
            made = self._run("--make-sample", str(pcap_path))
            self.assertEqual(made.returncode, 0, made.stderr)
            self.assertIn("Wrote", made.stdout)
            read = self._run("--read", str(pcap_path), "--no-color")
            self.assertEqual(read.returncode, 0, read.stderr)
            self.assertIn("DNS", read.stdout)
            self.assertIn("SSH banner", read.stdout)

    def test_missing_file_error(self):
        result = self._run("--read", "does-not-exist.pcap")
        self.assertEqual(result.returncode, 2)
        self.assertIn("capture file not found", result.stderr)

    def test_live_capture_without_npcap_fails_gracefully(self):
        # On this machine Npcap is not installed: the CLI must explain the
        # problem instead of dumping a traceback. On a machine with Npcap the
        # capture may succeed (return 0), so accept either clean behaviour.
        result = self._run("--count", "1", "--timeout", "1", "--no-color")
        self.assertIn(result.returncode, (0, 2))
        if result.returncode == 2:
            self.assertIn("live capture failed", result.stderr)
            self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
