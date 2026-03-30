from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml

from .types import Finding, ModbusEvent


@dataclass(frozen=True)
class RulesConfig:
    allowed_clients: set[str]
    allowed_servers: set[str]
    allowed_unit_ids: set[int]
    blocked_function_codes: set[int]
    unusual_function_codes: set[int]
    write_sensitive_ranges: list[tuple[int, int]]
    max_writes_per_src_per_minute: int | None


def load_rules(path: str | Path) -> RulesConfig:
    obj = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}

    def int_set(key: str) -> set[int]:
        v = obj.get(key, [])
        return {int(x) for x in (v or [])}

    def str_set(key: str) -> set[str]:
        v = obj.get(key, [])
        return {str(x) for x in (v or [])}

    ranges: list[tuple[int, int]] = []
    for r in (obj.get("write_sensitive_ranges") or []):
        if isinstance(r, dict):
            start = int(r.get("start"))
            end = int(r.get("end"))
        else:
            start = int(r[0])
            end = int(r[1])
        if end < start:
            start, end = end, start
        ranges.append((start, end))

    mw = obj.get("max_writes_per_src_per_minute")
    max_writes = int(mw) if mw is not None else None

    return RulesConfig(
        allowed_clients=str_set("allowed_clients"),
        allowed_servers=str_set("allowed_servers"),
        allowed_unit_ids=int_set("allowed_unit_ids"),
        blocked_function_codes=int_set("blocked_function_codes"),
        unusual_function_codes=int_set("unusual_function_codes"),
        write_sensitive_ranges=ranges,
        max_writes_per_src_per_minute=max_writes,
    )


def _is_write_fc(fc: int | None) -> bool:
    return fc in (0x05, 0x06, 0x0F, 0x10, 0x17)


def _parse_ts(ts: str | None) -> datetime | None:
    if not ts:
        return None
    s = ts.strip()
    if not s:
        return None
    # Accept ISO8601 with 'Z' suffix.
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _in_ranges(addr: int | None, ranges: list[tuple[int, int]]) -> bool:
    if addr is None:
        return False
    for start, end in ranges:
        if start <= addr <= end:
            return True
    return False


def _sev(v: str) -> str:
    vv = (v or "").lower().strip()
    if vv in ("low", "medium", "high"):
        return vv
    return "medium"


def evaluate_rules(events: list[ModbusEvent], cfg: RulesConfig) -> list[Finding]:
    findings: list[Finding] = []

    # Timestamp-based per-minute write counting (per source IP).
    writes_per_src_per_minute: dict[tuple[str, datetime], int] = {}

    for ev in events:
        src = ev.src_ip or "unknown"
        dst = ev.dst_ip or "unknown"
        fc = ev.function_code

        if cfg.allowed_clients and ev.src_ip and ev.src_ip not in cfg.allowed_clients:
            findings.append(
                Finding(
                    rule_id="unauthorized_client",
                    severity="high",
                    title="Unauthorized client device",
                    description=f"Source {src} is not in allowed_clients",
                    event=ev,
                    tags=["device", "allowlist"],
                )
            )

        if cfg.allowed_servers and ev.dst_ip and ev.dst_ip not in cfg.allowed_servers:
            findings.append(
                Finding(
                    rule_id="unauthorized_server",
                    severity="high",
                    title="Unexpected Modbus server target",
                    description=f"Destination {dst} is not in allowed_servers",
                    event=ev,
                    tags=["device", "allowlist"],
                )
            )

        if cfg.allowed_unit_ids and ev.unit_id is not None and ev.unit_id not in cfg.allowed_unit_ids:
            findings.append(
                Finding(
                    rule_id="unexpected_unit_id",
                    severity="medium",
                    title="Unexpected Modbus unit id",
                    description=f"unit_id={ev.unit_id} not in allowed_unit_ids",
                    event=ev,
                    tags=["protocol", "unit-id"],
                )
            )

        if fc is not None and fc in cfg.blocked_function_codes:
            findings.append(
                Finding(
                    rule_id="blocked_function_code",
                    severity="high",
                    title="Blocked Modbus function code observed",
                    description=f"function_code={fc} is blocked by policy",
                    event=ev,
                    tags=["protocol", "function-code"],
                )
            )

        if fc is not None and fc in cfg.unusual_function_codes:
            findings.append(
                Finding(
                    rule_id="unusual_function_code",
                    severity="medium",
                    title="Unusual Modbus function code",
                    description=f"function_code={fc} marked unusual",
                    event=ev,
                    tags=["protocol", "function-code"],
                )
            )

        if _is_write_fc(fc) and _in_ranges(ev.address, cfg.write_sensitive_ranges):
            findings.append(
                Finding(
                    rule_id="sensitive_range_write",
                    severity="high",
                    title="Write to sensitive register/coil range",
                    description=f"Write function {fc} to address={ev.address} is in sensitive range",
                    event=ev,
                    tags=["write", "range"],
                )
            )

        if _is_write_fc(fc):
            dt = _parse_ts(ev.timestamp)
            if dt is not None:
                bucket = dt.replace(second=0, microsecond=0)
                key = (src, bucket)
                writes_per_src_per_minute[key] = writes_per_src_per_minute.get(key, 0) + 1

    if cfg.max_writes_per_src_per_minute is not None:
        for (src, bucket), count in writes_per_src_per_minute.items():
            if count <= cfg.max_writes_per_src_per_minute:
                continue
            bucket_iso = bucket.isoformat().replace("+00:00", "Z")
            dummy = ModbusEvent(timestamp=bucket_iso, src_ip=src)
            findings.append(
                Finding(
                    rule_id="write_burst_per_minute",
                    severity="medium",
                    title="High write volume per minute",
                    description=(
                        f"Observed {count} write operations from {src} during minute starting {bucket_iso} "
                        f"(threshold={cfg.max_writes_per_src_per_minute})"
                    ),
                    event=dummy,
                    tags=["write", "rate", "minute-bucket"],
                )
            )

    return findings

