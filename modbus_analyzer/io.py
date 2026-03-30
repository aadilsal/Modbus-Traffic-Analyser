from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from scapy.all import IP, TCP, rdpcap  # type: ignore

from .modbus import decode_mbap_and_pdu
from .types import ModbusEvent


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_events_from_pcap(pcap_path: str | Path) -> list[ModbusEvent]:
    p = Path(pcap_path)
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f'PCAP file not found: "{p}"')
    packets = rdpcap(str(p))
    events: list[ModbusEvent] = []

    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            continue
        ip = pkt[IP]
        tcp = pkt[TCP]

        # Modbus/TCP is typically port 502, but allow either direction.
        if tcp.sport != 502 and tcp.dport != 502:
            continue

        raw = bytes(tcp.payload)
        if not raw:
            continue

        ev = decode_mbap_and_pdu(raw, kind="unknown")
        if ev is None:
            continue

        # Timestamp if available, otherwise use "now" (keeps pipeline stable).
        ts = None
        if hasattr(pkt, "time"):
            try:
                ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc).isoformat().replace("+00:00", "Z")
            except Exception:
                ts = None
        if ts is None:
            ts = _iso_now()

        # Heuristic: if going to port 502, likely a request.
        kind = "request" if tcp.dport == 502 else "response"

        ev = replace(
            ev,
            timestamp=ts,
            src_ip=str(ip.src),
            dst_ip=str(ip.dst),
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            kind=kind,  # type: ignore[arg-type]
        )
        events.append(ev)

    return events


def load_events_from_jsonl(log_path: str | Path) -> list[ModbusEvent]:
    p = Path(log_path)
    events: list[ModbusEvent] = []

    for line in p.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        obj = json.loads(s)

        ev = ModbusEvent(
            timestamp=obj.get("timestamp"),
            src_ip=obj.get("src_ip"),
            dst_ip=obj.get("dst_ip"),
            src_port=obj.get("src_port"),
            dst_port=obj.get("dst_port"),
            transaction_id=obj.get("transaction_id"),
            protocol_id=obj.get("protocol_id"),
            length=obj.get("length"),
            unit_id=obj.get("unit_id"),
            function_code=obj.get("function_code"),
            kind=obj.get("kind", "unknown"),
            address=obj.get("address"),
            quantity=obj.get("quantity"),
            read_address=obj.get("read_address"),
            read_quantity=obj.get("read_quantity"),
            write_address=obj.get("write_address"),
            write_quantity=obj.get("write_quantity"),
            values=obj.get("values"),
            value=obj.get("value"),
            notes=list(obj.get("notes", [])),
            extra=dict(obj.get("extra", {})),
        )
        events.append(ev)

    return events


def iter_events(*, pcap: str | None, log: str | None) -> Iterable[ModbusEvent]:
    if pcap:
        yield from load_events_from_pcap(pcap)
    if log:
        yield from load_events_from_jsonl(log)

