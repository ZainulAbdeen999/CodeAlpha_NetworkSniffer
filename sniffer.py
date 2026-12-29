#!/usr/bin/env python3
"""CodeAlpha - Basic Network Sniffer.

A friendly command-line packet sniffer built on Scapy.  It captures traffic,
dissects common protocols (Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP, DNS,
HTTP, TLS and SSH) and prints a readable line per packet with optional payload
hex dumps and an end-of-capture traffic summary.

Examples
--------
    python sniffer.py --list
    python sniffer.py --demo --verbose
    python sniffer.py --demo --payload --json stats.json
    python sniffer.py --make-sample samples/demo_capture.pcap
    python sniffer.py --read samples/demo_capture.pcap
    python sniffer.py --count 25 --filter "tcp port 80"
    python sniffer.py --iface "Wi-Fi" --count 20 --write evidence.pcap

Only capture traffic on networks you own or have explicit permission to test.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:  # colorama is optional; only needed for ANSI colours on older Windows consoles
    from colorama import just_fix_windows_console
except Exception:  # pragma: no cover - optional dependency
    just_fix_windows_console = None  # type: ignore[assignment]

from netsniff import __version__
from netsniff.capture import (
    PcapStreamWriter,
    iter_pcap,
    list_interfaces,
    sniff_live,
    write_pcap,
)
from netsniff.dissector import analyze_packet
from netsniff.formatter import (
    format_packet,
    render_banner,
    render_stats,
    strip_ansi,
)
from netsniff.sample_data import build_demo_packets
from netsniff.stats import CaptureStats


class Pipeline:
    """State shared while packets are being processed and printed."""

    def __init__(self, args: argparse.Namespace, color: bool, log_handle: Any = None) -> None:
        self.args = args
        self.color = color
        self.log_handle = log_handle
        self.stats = CaptureStats()
        self.counter = 0
        self.packets_json: list[dict[str, Any]] = []
        self.writer: PcapStreamWriter | None = None

    def emit(self, text: str) -> None:
        print(text, flush=True)
        if self.log_handle is not None:
            self.log_handle.write(strip_ansi(text) + "\n")
            self.log_handle.flush()

    def handle(self, pkt: Any) -> None:
        self.counter += 1
        info = analyze_packet(pkt, number=self.counter)
        self.stats.add(info)
        if self.writer is not None:
            self.writer.write(pkt)
        if self.args.json:
            self.packets_json.append(info.to_dict())
        if self.args.quiet:
            return
        line = format_packet(
            info,
            color=self.color,
            verbose=self.args.verbose,
            show_payload=self.args.payload,
            max_bytes=self.args.max_bytes,
        )
        self.emit(line)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sniffer.py",
        description="CodeAlpha Basic Network Sniffer - capture and inspect network packets with Scapy.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Modes:\n"
            "  live capture (default)   capture packets from a network interface\n"
            "  --read FILE              analyse packets from an existing .pcap file\n"
            "  --demo                   analyse a built-in synthetic training capture\n"
            "  --make-sample FILE       write the synthetic capture to a .pcap file\n"
            "  --list                   show available network interfaces\n\n"
            "Examples:\n"
            "  python sniffer.py --demo --verbose\n"
            "  python sniffer.py --read samples/demo_capture.pcap --payload\n"
            "  python sniffer.py --count 20 --filter \"tcp port 443\"\n\n"
            "Ethics: only capture traffic on networks you own or have permission to test."
        ),
    )
    source = parser.add_argument_group("input / output")
    source.add_argument("--read", metavar="PCAP", help="read and analyse packets from a .pcap file")
    source.add_argument("--write", metavar="PCAP", help="save processed packets to a .pcap file")
    source.add_argument("--demo", action="store_true", help="run the built-in synthetic training capture (no NIC needed)")
    source.add_argument("--make-sample", metavar="PCAP", help="write the synthetic demo capture to a .pcap file and exit")
    source.add_argument("--json", metavar="FILE", help="export packets and statistics as JSON")
    source.add_argument("--log", metavar="FILE", help="also write a plain-text (no colours) transcript to FILE")

    capture = parser.add_argument_group("live capture options")
    capture.add_argument("--list", action="store_true", help="list available network interfaces and exit")
    capture.add_argument("--iface", metavar="NAME", help="interface name (or index from --list) to sniff on")
    capture.add_argument("--count", type=int, default=0, metavar="N", help="stop after N packets (0 = no limit)")
    capture.add_argument("--timeout", type=float, default=None, metavar="SECONDS", help="stop live capture after SECONDS")
    capture.add_argument("--filter", metavar="BPF", help='BPF filter for live capture, e.g. "tcp port 80"')

    display = parser.add_argument_group("display options")
    display.add_argument("-v", "--verbose", action="store_true", help="show layer stack, MACs, TTL/flags and payload size")
    display.add_argument("--payload", action="store_true", help="print a hex + ASCII dump of each packet payload")
    display.add_argument("--max-bytes", type=int, default=128, metavar="N", help="max payload bytes to dump (default: 128)")
    display.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    display.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--quiet", action="store_true", help="suppress the banner and per-packet lines (summary only)")
    return parser


def _print_interfaces() -> None:
    interfaces = list_interfaces()
    print(f"Available capture interfaces ({len(interfaces)}):\n")
    for index, iface in enumerate(interfaces):
        print(f"  [{index}] {iface['name']}")
        if iface["description"]:
            print(f"        Description : {iface['description']}")
        if iface["mac"]:
            print(f"        MAC         : {iface['mac']}")
        if iface["ips"]:
            print(f"        IPs         : {', '.join(iface['ips'])}")
    print("\nTip: pass the name or index with --iface, e.g. --iface 3")


def _resolve_iface(value: str | None) -> str | None:
    if not value:
        return None
    if value.isdigit():
        interfaces = list_interfaces()
        index = int(value)
        if 0 <= index < len(interfaces):
            return interfaces[index]["name"]
        raise SystemExit(f"error: interface index {index} is out of range (use --list)")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # ------------------------------------------------------------------ list
    if args.list:
        _print_interfaces()
        return 0

    # ----------------------------------------------------------- make sample
    if args.make_sample:
        packets = build_demo_packets()
        target = Path(args.make_sample)
        target.parent.mkdir(parents=True, exist_ok=True)
        count = write_pcap(target, packets)
        print(f"Wrote {count} synthetic packets to {target}")
        return 0

    # Validate modes
    if args.read and args.demo:
        parser.error("--read and --demo cannot be combined")
    if args.count < 0:
        parser.error("--count must be 0 or greater")
    if args.max_bytes < 1:
        parser.error("--max-bytes must be at least 1")

    # Resolve output writer paths early so we fail fast on bad directories
    mode = "read" if args.read else ("demo" if args.demo else "live")
    if mode == "read" and not Path(args.read).is_file():
        print(f"error: capture file not found: {args.read}", file=sys.stderr)
        return 2

    # Determine whether ANSI colour should be used
    use_color = (
        not args.no_color
        and not os.environ.get("NO_COLOR")
        and sys.stdout.isatty()
    )
    if use_color and just_fix_windows_console is not None:
        try:
            just_fix_windows_console()
        except Exception:
            pass

    log_handle = None
    banner = ""

    try:
        if args.log:
            log_path = Path(args.log)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_handle = log_path.open("w", encoding="utf-8")
            log_handle.write(
                f"# CodeAlpha Network Sniffer transcript - {datetime.now(timezone.utc).isoformat()}\n"
            )

        pipeline = Pipeline(args, color=use_color, log_handle=log_handle)

        # ------------------------------------------------------------------ banner
        if mode == "read":
            detail = f"reading {args.read}"
        elif mode == "demo":
            detail = "synthetic training traffic - no network access required"
        else:
            iface_label = args.iface or "(default interface)"
            detail = f"interface: {iface_label}" + (f" | filter: {args.filter}" if args.filter else "")
        if not args.quiet:
            banner = render_banner(mode.upper(), detail, color=use_color)
            pipeline.emit(banner)
            if args.filter and mode != "live":
                pipeline.emit(
                    "note: --filter only applies to live capture; showing all packets.\n"
                )
            print()

        # Open the optional pcap writer
        if args.write:
            try:
                pipeline.writer = PcapStreamWriter(args.write)
            except Exception as exc:
                print(f"error: cannot write PCAP file {args.write}: {exc}", file=sys.stderr)
                return 2

        started_at = datetime.now(timezone.utc)
        interrupted = False

        # ------------------------------------------------------------------ run
        try:
            if mode == "read":
                for pkt in iter_pcap(args.read):
                    if args.count and pipeline.counter >= args.count:
                        break
                    pipeline.handle(pkt)
            elif mode == "demo":
                for pkt in build_demo_packets():
                    if args.count and pipeline.counter >= args.count:
                        break
                    pipeline.handle(pkt)
            else:
                iface = _resolve_iface(args.iface)
                if not args.quiet:
                    print("Capturing... press Ctrl+C to stop.\n", flush=True)

                def on_packet(pkt: Any) -> None:
                    pipeline.handle(pkt)

                if args.quiet:
                    # still process silently, but keep the callback
                    pass
                sniff_live(
                    on_packet,
                    iface=iface,
                    count=args.count,
                    timeout=args.timeout,
                    bpf_filter=args.filter,
                )
        except KeyboardInterrupt:
            interrupted = True
            print("\nCapture interrupted by user - showing summary.", file=sys.stderr)
        except FileNotFoundError:
            raise
        except Exception as exc:
            if mode == "live":
                print(
                    "\nerror: live capture failed.\n"
                    f"  {type(exc).__name__}: {exc}\n"
                    "  On Windows this usually means Npcap is not installed (https://npcap.com).\n"
                    "  Without Npcap you can still use --demo, --make-sample and --read.",
                    file=sys.stderr,
                )
                return 2
            print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        finally:
            if pipeline.writer is not None:
                pipeline.writer.close()

        # ------------------------------------------------------------- summary
        finished_at = datetime.now(timezone.utc)
        summary = render_stats(pipeline.stats, color=use_color)
        pipeline.emit(summary)

        if args.write:
            print(f"Saved {pipeline.counter} packet(s) to {args.write}")

        # ------------------------------------------------------------- JSON export
        if args.json:
            payload = {
                "tool": "CodeAlpha Network Sniffer",
                "version": __version__,
                "mode": mode,
                "source": args.read if mode == "read" else args.iface if mode == "live" else "synthetic-demo",
                "bpf_filter": args.filter if mode == "live" else None,
                "started_at": started_at.isoformat(),
                "finished_at": finished_at.isoformat(),
                "interrupted": interrupted,
                "stats": pipeline.stats.to_dict(),
                "packets": pipeline.packets_json,
            }
            json_path = Path(args.json)
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            print(f"JSON report written to {json_path}")

        return 0
    finally:
        if log_handle is not None:
            try:
                log_handle.write(f"# transcript ended {datetime.now(timezone.utc).isoformat()}\n")
                log_handle.close()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
