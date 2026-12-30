#!/usr/bin/env python3
"""Write the test traffic as a pcap. Usage: make_zeek_inputs.py <outdir>"""
import sys
from pathlib import Path

from scapy.all import wrpcap

from flows import cases

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
wrpcap(str(out / "zeek.pcap"), [p for _, pk, _, _ in cases() for p in pk])
