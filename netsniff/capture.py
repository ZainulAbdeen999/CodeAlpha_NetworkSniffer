"""Capture backends: live sniffing via Scapy, PCAP reading and writing."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from scapy.config import conf
from scapy.sendrecv import sniff
from scapy.utils import PcapReader, PcapWriter, wrpcap


def list_interfaces() -> list[dict[str, Any]]:
    """Return the network interfaces Scapy can see, with IPs and MACs."""
    interfaces: list[dict[str, Any]] = []
    try:
        values = list(conf.ifaces.values())
    except Exception:
        values = []

    for iface in values:
        ips: list[str] = []
        raw_ips = getattr(iface, "ips", None)
        try:
            if isinstance(raw_ips, dict):
                for family in (4, 6):
                    for value in raw_ips.get(family) or []:
                        text = str(value)
                        if text and text not in ips:
                            ips.append(text)
            elif raw_ips:
                for value in raw_ips:
                    text = str(value)
                    if text and text not in ips:
                        ips.append(text)
        except Exception:
            pass
        if not ips and getattr(iface, "ip", None):
            ips.append(str(iface.ip))

        interfaces.append(
            {
                "name": str(getattr(iface, "name", iface)),
                "description": str(getattr(iface, "description", "") or ""),
                "mac": str(getattr(iface, "mac", "") or ""),
                "guid": str(getattr(iface, "guid", "") or ""),
                "ips": ips,
            }
        )
    return interfaces


def iter_pcap(path: str | Path) -> Iterator[Any]:
    """Stream packets out of a .pcap / .pcapng file."""
    reader = PcapReader(str(path))
    try:
        for pkt in reader:
            yield pkt
    finally:
        try:
            reader.close()
        except Exception:
            pass


def read_pcap(path: str | Path) -> list[Any]:
    return list(iter_pcap(path))


def write_pcap(path: str | Path, packets: Iterable[Any]) -> int:
    """Write packets to a PCAP file and return how many were written."""
    packet_list = list(packets)
    wrpcap(str(path), packet_list)
    return len(packet_list)


class PcapStreamWriter:
    """Append packets to a PCAP file as they are captured.

    Use as a context manager::

        with PcapStreamWriter("out.pcap") as writer:
            writer.write(pkt)
    """

    def __init__(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = str(path)
        self._writer = PcapWriter(self.path, append=False, sync=True)
        self.count = 0

    def write(self, pkt: Any) -> None:
        self._writer.write(pkt)
        self.count += 1

    def close(self) -> None:
        try:
            self._writer.close()
        except Exception:
            pass

    def __enter__(self) -> "PcapStreamWriter":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def sniff_live(
    on_packet: Callable[[Any], None],
    iface: str | None = None,
    count: int = 0,
    timeout: float | None = None,
    bpf_filter: str | None = None,
) -> None:
    """Capture live packets and hand each one to ``on_packet``.

    Requires Npcap (Windows) or root / CAP_NET_RAW (Linux / macOS) plus
    libpcap.  Scapy raises a descriptive error when that is missing.
    """
    kwargs: dict[str, Any] = {
        "prn": on_packet,
        "store": False,
        "count": int(count or 0),
    }
    if iface:
        kwargs["iface"] = iface
    if timeout:
        kwargs["timeout"] = float(timeout)
    if bpf_filter:
        kwargs["filter"] = bpf_filter
    sniff(**kwargs)
