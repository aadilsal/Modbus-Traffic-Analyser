from __future__ import annotations

from .io import iter_events
from .rules import RulesConfig, evaluate_rules, load_rules
from .types import AnalysisResult, ModbusEvent


def analyze(*, pcap: str | None, log: str | None, rules_path: str) -> AnalysisResult:
    events = list(iter_events(pcap=pcap, log=log))
    cfg = load_rules(rules_path)
    findings = evaluate_rules(events, cfg)
    return AnalysisResult(events=events, findings=findings)

