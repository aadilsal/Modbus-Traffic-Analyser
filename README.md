# Modbus Traffic Analyzer (Modbus/TCP)

Parse Modbus/TCP traffic from a **PCAP** (TCP port 502) or from **simulated logs**, extract protocol fields (function codes, reads/writes, register ranges, unit id, src/dst), and flag suspicious activity via a **simple rule engine**.

## Features

- Decode Modbus/TCP MBAP header + PDU (no PLC vendor SDK required)
- Extract:
  - Function code, unit id, transaction id
  - Read requests (start address + quantity)
  - Write requests (address/value(s))
  - Source/Destination IP + ports (when parsing PCAP)
- Rule-based detection:
  - Unusual/blocked function codes
  - Writes to sensitive ranges
  - Excessive write volume (bursting)
  - Unknown / unauthorized devices (allowlists)
- Output:
  - Human-readable text report
  - JSON report for pipelines

## Install

Create a virtualenv, then:

```bash
pip install -r requirements.txt
```

## Quick start

### 1) Parse a PCAP

```bash
python -m modbus_analyzer analyze --pcap "capture.pcap" --rules rules/example_rules.yaml --out report.json --text report.txt
```

### 2) Parse simulated logs (JSONL)

Simulated logs are newline-delimited JSON objects, one event per line:

```bash
python -m modbus_analyzer analyze --log "samples/simulated_modbus.jsonl" --rules rules/example_rules.yaml --out report.json --text report.txt
```

### 3) Streamlit UI

```bash
streamlit run streamlit_app.py
```

## Input formats

### PCAP

- TCP port **502** (standard Modbus/TCP)
- Decoding is based on MBAP header:
  - Transaction ID (2)
  - Protocol ID (2) (must be 0)
  - Length (2)
  - Unit ID (1)
  - PDU (Function code + data)

### Simulated JSONL

Each line:

```json
{"timestamp":"2026-03-30T12:00:00Z","src_ip":"10.0.0.5","dst_ip":"10.0.0.10","src_port":50123,"dst_port":502,"unit_id":1,"function_code":6,"address":100,"value":123}
```

Fields are flexible; the analyzer will use what’s present.

## Rules

Rules are configured via YAML. See `rules/example_rules.yaml`.

## Notes / limitations

- This focuses on **Modbus/TCP** (not RTU-over-serial).
- Encrypted/VPN encapsulated captures won’t be decodable without the cleartext stream.
- On Windows, PCAP parsing via Scapy may warn about missing `libpcap` unless you have **Npcap** installed; JSONL analysis will still work.

