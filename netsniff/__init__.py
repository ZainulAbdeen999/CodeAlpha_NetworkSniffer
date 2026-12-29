"""CodeAlpha Basic Network Sniffer - a small, readable packet analysis toolkit.

The package is intentionally split into small modules:

``dissector``   turn a Scapy packet into a flat, human-friendly ``PacketInfo``
``stats``       accumulate capture statistics and export them as JSON
``formatter``   colourised terminal output (packet lines, hex dumps, summary)
``capture``     live capture, PCAP reading/writing and interface listing
``sample_data`` a deterministic, synthetic demo capture (safe, no real traffic)
"""

import logging

# Scapy logs a warning when libpcap/Npcap is unavailable. On machines without
# Npcap the offline and demo modes still work perfectly, so keep that noise out
# of our clean CLI output.
for _name in ("scapy.runtime", "scapy.loading"):
    logging.getLogger(_name).setLevel(logging.ERROR)

__version__ = "1.0.0"
