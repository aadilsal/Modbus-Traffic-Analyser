from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal


@dataclass(frozen=True)
class ModbusEvent:
    timestamp: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None

    transaction_id: int | None = None
    protocol_id: int | None = None
    length: int | None = None
    unit_id: int | None = None
    function_code: int | None = None

    kind: Literal["request", "response", "unknown"] = "unknown"

    # Common decoded fields (populated when applicable)
    address: int | None = None
    quantity: int | None = None
    # Function 0x17 (Read/Write Multiple Registers) uses both read + write ranges.
    read_address: int | None = None
    read_quantity: int | None = None
    write_address: int | None = None
    write_quantity: int | None = None
    values: list[int] | None = None
    value: int | None = None

    raw_pdu: bytes | None = None
    notes: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Literal["low", "medium", "high"]
    title: str
    description: str
    event: ModbusEvent
    tags: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class AnalysisResult:
    events: list[ModbusEvent]
    findings: list[Finding]

