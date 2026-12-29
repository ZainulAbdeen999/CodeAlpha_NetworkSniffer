"""Terminal formatting: coloured packet lines, hex dumps and summary tables."""

from __future__ import annotations

import re
from datetime import datetime

from .dissector import PacketInfo, format_hexdump
from .stats import CaptureStats


RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
CYAN = "\x1b[36m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
MAGENTA = "\x1b[35m"
BLUE = "\x1b[34m"
RED = "\x1b[31m"
WHITE = "\x1b[97m"
BRIGHT_CYAN = "\x1b[96m"
BRIGHT_GREEN = "\x1b[92m"
GREY = "\x1b[90m"

PROTOCOL_COLORS = {
    "ARP": YELLOW,
    "DNS": CYAN,
    "HTTP": GREEN,
    "TLS": MAGENTA,
    "TCP": BLUE,
    "UDP": CYAN,
    "ICMP": YELLOW,
    "ICMPv6": YELLOW,
    "SSH": BRIGHT_GREEN,
    "QUIC": MAGENTA,
    "IP": WHITE,
    "OTHER": GREY,
}

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{RESET}" if enabled else text


def _timestamp(ts: float) -> str:
    try:
        if not ts:
            return "--:--:--.---"
        return datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]
    except Exception:
        return "--:--:--.---"


def render_banner(mode: str, detail: str = "", color: bool = True) -> str:
    """Small title card shown when a capture starts."""
    title = "CodeAlpha  |  Basic Network Sniffer"
    line = "+" + "-" * 62 + "+"
    rows = [
        line,
        "| " + title.ljust(60) + " |",
        "| " + f"Mode: {mode}".ljust(60) + " |",
    ]
    if detail:
        rows.append("| " + detail[:60].ljust(60) + " |")
    rows.append(line)
    text = "\n".join(rows)
    return _paint(text, CYAN, color)


def format_packet(
    info: PacketInfo,
    color: bool = True,
    verbose: bool = False,
    show_payload: bool = False,
    max_bytes: int = 128,
) -> str:
    """Format one packet as a main line plus optional detail lines."""
    ts = _timestamp(info.timestamp)
    proto_raw = f"{info.protocol:<16}"
    proto_color = PROTOCOL_COLORS.get(info.protocol, WHITE)
    proto = _paint(proto_raw, proto_color + (BOLD if color else ""), color)

    endpoints = f"{info.src_endpoint} -> {info.dst_endpoint}"
    if len(endpoints) > 48:
        endpoints = endpoints[:45] + "..."

    summary = info.summary
    if len(summary) > 110:
        summary = summary[:107] + "..."

    main = (
        f"{_paint(f'[{info.number:04d}]', GREY, color)} "
        f"{ts:<12}  {proto}  {endpoints:<48}  "
        f"{_paint(f'len={info.length:<5}', GREY, color)}  {summary}"
    )
    lines = [main]

    if verbose:
        if info.layer_stack:
            lines.append(
                f"        {_paint('layers:', GREY, color)} "
                + " > ".join(info.layer_stack)
            )
        details: list[str] = []
        if info.src_mac or info.dst_mac:
            details.append(f"mac {info.src_mac or '?'} -> {info.dst_mac or '?'}")
        if info.ttl is not None:
            details.append(f"ttl/hop-limit {info.ttl}")
        if info.tcp_flags:
            details.append(f"tcp flags [{info.tcp_flags}]")
        if info.src_port is not None and info.dst_port is not None:
            details.append(f"ports {info.src_port} -> {info.dst_port}")
        if info.dns_query:
            dns_text = f"dns {info.dns_type} {info.dns_query}"
            if info.dns_answer:
                dns_text += f" -> {info.dns_answer}"
            details.append(dns_text)
        if info.tls_sni:
            details.append(f"sni {info.tls_sni}")
        if info.payload:
            details.append(f"payload {len(info.payload)} byte(s)")
        if details:
            lines.append(f"        {_paint(' | '.join(details), DIM, color)}")

    if show_payload and info.payload:
        dump = format_hexdump(info.payload, limit=max_bytes)
        for dump_line in dump.splitlines():
            lines.append(f"        {_paint(dump_line, DIM, color)}")

    return "\n".join(lines)


def _bar(value: int, maximum: int, width: int = 22) -> str:
    if maximum <= 0:
        return ""
    filled = max(1, round(value / maximum * width)) if value > 0 else 0
    return "#" * filled


def render_stats(stats: CaptureStats, color: bool = True) -> str:
    """Human-readable capture summary with ASCII bar charts."""
    out: list[str] = []
    heading = " CAPTURE SUMMARY "
    out.append("")
    out.append(
        _paint(
            f"{heading:=^66}",
            CYAN + BOLD,
            color,
        )
    )
    out.append(f"  Packets captured : {stats.total_packets}")
    out.append(f"  Bytes on the wire: {stats.total_bytes:,}")
    out.append(f"  Capture duration : {stats.duration:.3f} s")
    out.append(f"  Average packet   : {stats.avg_packet_size:.1f} bytes")
    out.append(f"  Packets / second : {stats.packets_per_second:.2f}")

    if stats.protocols:
        max_count = max(stats.protocols.values())
        out.append("")
        out.append(_paint("  Protocol mix", BOLD, color))
        out.append(
            f"    {'Protocol':<12} {'Packets':>8} {'Share':>7}  Distribution"
        )
        for proto, count in stats.protocols.most_common():
            share = (count / stats.total_packets * 100) if stats.total_packets else 0
            bar = _bar(count, max_count)
            proto_color = PROTOCOL_COLORS.get(proto, WHITE)
            out.append(
                f"    {_paint(f'{proto:<12}', proto_color, color)} "
                f"{count:>8} {share:>6.1f}%  {_paint(bar, proto_color, color)}"
            )

    def _section(title: str, rows: list[list], empty: str = "none") -> None:
        out.append("")
        out.append(_paint(f"  {title}", BOLD, color))
        if not rows:
            out.append(f"    {empty}")
            return
        width = max(len(str(row[0])) for row in rows)
        width = min(max(width, 12), 44)
        for key, count in rows:
            key_text = str(key)
            if len(key_text) > width:
                key_text = key_text[: width - 3] + "..."
            out.append(f"    {key_text:<{width}}  {count}")

    _section("Top source IPs / MACs", stats.to_dict()["top_sources"])
    _section("Top destination IPs / MACs", stats.to_dict()["top_destinations"])
    _section("Top conversations", stats.to_dict()["top_conversations"])
    _section("Top destination ports", stats.to_dict()["top_destination_ports"])
    _section("Top source ports", stats.to_dict()["top_source_ports"], empty="none")
    out.append("")
    return "\n".join(out)
