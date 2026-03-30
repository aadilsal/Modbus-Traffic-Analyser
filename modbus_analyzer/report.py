from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .types import AnalysisResult, Finding, ModbusEvent


def _json_safe(obj):
    if isinstance(obj, bytes):
        return {"encoding": "hex", "data": obj.hex()}
    if isinstance(obj, dict):
        return {k: _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_json_safe(x) for x in obj]
    if isinstance(obj, tuple):
        return [_json_safe(x) for x in obj]
    return obj


def _event_summary(ev: ModbusEvent) -> str:
    parts: list[str] = []
    if ev.timestamp:
        parts.append(ev.timestamp)
    if ev.src_ip and ev.dst_ip:
        parts.append(f"{ev.src_ip}:{ev.src_port or '-'} -> {ev.dst_ip}:{ev.dst_port or '-'}")
    if ev.unit_id is not None:
        parts.append(f"unit={ev.unit_id}")
    if ev.function_code is not None:
        parts.append(f"fc={ev.function_code}")
    if ev.address is not None:
        parts.append(f"addr={ev.address}")
    if ev.quantity is not None:
        parts.append(f"qty={ev.quantity}")
    if ev.read_address is not None or ev.read_quantity is not None:
        parts.append(f"read={ev.read_address or '-'}:{ev.read_quantity or '-'}")
    if ev.write_address is not None or ev.write_quantity is not None:
        parts.append(f"write={ev.write_address or '-'}:{ev.write_quantity or '-'}")
    if ev.value is not None:
        parts.append(f"value={ev.value}")
    if ev.values:
        parts.append(f"values={len(ev.values)}")
    if ev.notes:
        parts.append(f"notes={'; '.join(ev.notes)}")
    return " | ".join(parts) if parts else "(empty event)"


def to_json(result: AnalysisResult) -> str:
    obj = {
        "events": [_json_safe(asdict(e)) for e in result.events],
        "findings": [_json_safe(asdict(f)) for f in result.findings],
        "stats": {
            "events": len(result.events),
            "findings": len(result.findings),
            "findings_by_severity": {
                "high": sum(1 for f in result.findings if f.severity == "high"),
                "medium": sum(1 for f in result.findings if f.severity == "medium"),
                "low": sum(1 for f in result.findings if f.severity == "low"),
            },
        },
    }
    return json.dumps(obj, indent=2, sort_keys=False)


def to_text(result: AnalysisResult) -> str:
    lines: list[str] = []
    lines.append("Modbus Traffic Analyzer Report")
    lines.append("=" * 30)
    lines.append(f"Events:   {len(result.events)}")
    lines.append(f"Findings: {len(result.findings)}")
    lines.append("")

    if result.findings:
        lines.append("Findings")
        lines.append("-" * 30)
        for i, f in enumerate(result.findings, 1):
            lines.append(f"{i}. [{f.severity.upper()}] {f.title} ({f.rule_id})")
            lines.append(f"   {f.description}")
            lines.append(f"   Event: {_event_summary(f.event)}")
            if f.tags:
                lines.append(f"   Tags: {', '.join(f.tags)}")
            lines.append("")
    else:
        lines.append("No findings.")
        lines.append("")

    lines.append("Sample events (first 20)")
    lines.append("-" * 30)
    for ev in result.events[:20]:
        lines.append(_event_summary(ev))

    return "\n".join(lines) + "\n"


def write_outputs(result: AnalysisResult, *, json_path: str | None, text_path: str | None) -> None:
    if json_path:
        Path(json_path).write_text(to_json(result), encoding="utf-8")
    if text_path:
        Path(text_path).write_text(to_text(result), encoding="utf-8")

