"""Capture statistics: protocol mix, talkers, conversations and ports."""

from __future__ import annotations

from collections import Counter
from typing import Any

from .dissector import PacketInfo


def _top(counter: Counter, limit: int = 5) -> list[list[Any]]:
    return [[key, count] for key, count in counter.most_common(limit)]


class CaptureStats:
    """Accumulates simple traffic statistics while packets are processed."""

    def __init__(self) -> None:
        self.total_packets = 0
        self.total_bytes = 0
        self.start_time: float | None = None
        self.end_time: float | None = None
        self.protocols: Counter[str] = Counter()
        self.sources: Counter[str] = Counter()
        self.destinations: Counter[str] = Counter()
        self.conversations: Counter[str] = Counter()
        self.destination_ports: Counter[str] = Counter()
        self.source_ports: Counter[str] = Counter()

    def add(self, info: PacketInfo) -> None:
        self.total_packets += 1
        self.total_bytes += int(info.length or 0)
        ts = float(info.timestamp or 0.0)
        if self.start_time is None or ts < self.start_time:
            self.start_time = ts
        if self.end_time is None or ts > self.end_time:
            self.end_time = ts

        self.protocols[info.protocol] += 1

        src = info.src_ip or info.src_mac or "unknown"
        dst = info.dst_ip or info.dst_mac or "unknown"
        self.sources[src] += 1
        self.destinations[dst] += 1
        self.conversations[f"{src} -> {dst}"] += 1

        if info.src_port is not None:
            self.source_ports[f"{info.src_port}/{info.protocol}"] += 1
        if info.dst_port is not None:
            self.destination_ports[f"{info.dst_port}/{info.protocol}"] += 1

    @property
    def duration(self) -> float:
        if self.start_time is None or self.end_time is None:
            return 0.0
        return max(0.0, self.end_time - self.start_time)

    @property
    def avg_packet_size(self) -> float:
        return (self.total_bytes / self.total_packets) if self.total_packets else 0.0

    @property
    def packets_per_second(self) -> float:
        duration = self.duration
        return (self.total_packets / duration) if duration > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "duration_seconds": round(self.duration, 3),
            "avg_packet_size": round(self.avg_packet_size, 1),
            "packets_per_second": round(self.packets_per_second, 2),
            "protocols": dict(self.protocols.most_common()),
            "top_sources": _top(self.sources),
            "top_destinations": _top(self.destinations),
            "top_conversations": _top(self.conversations),
            "top_destination_ports": _top(self.destination_ports),
            "top_source_ports": _top(self.source_ports, 3),
        }
