from __future__ import annotations

import argparse
from pathlib import Path

from .analyze import analyze
from .report import write_outputs


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="modbus_analyzer", description="Parse Modbus/TCP traffic and flag suspicious activity.")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="Analyze a PCAP and/or simulated logs")
    a.add_argument("--pcap", type=str, default=None, help="Path to PCAP file (Modbus/TCP port 502)")
    a.add_argument("--log", type=str, default=None, help="Path to simulated JSONL logs")
    a.add_argument("--rules", type=str, required=True, help="Path to YAML rules file")
    a.add_argument("--out", type=str, default=None, help="Write JSON report to this path")
    a.add_argument("--text", type=str, default=None, help="Write text report to this path")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    ns = parser.parse_args(argv)

    if ns.cmd == "analyze":
        if not ns.pcap and not ns.log:
            parser.error("Provide at least one of --pcap or --log")

        if ns.pcap:
            p = Path(ns.pcap)
            if not p.exists() or not p.is_file():
                parser.error(f'PCAP file not found: "{ns.pcap}"')

        if ns.log:
            p = Path(ns.log)
            if not p.exists() or not p.is_file():
                parser.error(f'Log file not found: "{ns.log}"')

        p = Path(ns.rules)
        if not p.exists() or not p.is_file():
            parser.error(f'Rules file not found: "{ns.rules}"')

        result = analyze(pcap=ns.pcap, log=ns.log, rules_path=ns.rules)
        write_outputs(result, json_path=ns.out, text_path=ns.text)

        # If no output paths provided, print text to stdout.
        if not ns.out and not ns.text:
            from .report import to_text

            print(to_text(result), end="")
        return 0

    parser.error(f"Unknown command {ns.cmd}")
    return 2

