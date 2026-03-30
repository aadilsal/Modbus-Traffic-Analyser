from __future__ import annotations

import tempfile
from dataclasses import asdict
from pathlib import Path

import streamlit as st

from modbus_analyzer.analyze import analyze
from modbus_analyzer.report import to_json, to_text


st.set_page_config(page_title="Modbus Traffic Analyzer", layout="wide")

st.title("Modbus Traffic Analyzer")
st.caption("Upload a PCAP (Modbus/TCP port 502) or simulated JSONL logs, apply YAML rules, and review suspicious findings.")


def _save_upload(upload, suffix: str) -> str:
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as f:
        f.write(upload.getbuffer())
        return f.name


with st.sidebar:
    st.header("Inputs")
    pcap_up = st.file_uploader("PCAP file", type=["pcap", "pcapng"])
    log_up = st.file_uploader("Simulated logs (JSONL)", type=["jsonl", "txt"])

    st.header("Rules")
    rules_mode = st.radio("Rules source", ["Use example rules", "Upload rules YAML"], index=0)
    rules_up = None
    if rules_mode == "Upload rules YAML":
        rules_up = st.file_uploader("Rules YAML", type=["yaml", "yml"])

    st.header("Run")
    run = st.button("Analyze", type="primary", use_container_width=True)


if run:
    if not pcap_up and not log_up:
        st.error("Provide at least one input: PCAP or JSONL logs.")
        st.stop()

    if rules_mode == "Upload rules YAML" and not rules_up:
        st.error("Upload a rules YAML file (or switch to example rules).")
        st.stop()

    pcap_path = None
    log_path = None
    rules_path = None

    if pcap_up:
        pcap_path = _save_upload(pcap_up, suffix=Path(pcap_up.name).suffix or ".pcap")
    if log_up:
        log_path = _save_upload(log_up, suffix=Path(log_up.name).suffix or ".jsonl")

    if rules_mode == "Use example rules":
        rules_path = str(Path(__file__).parent / "rules" / "example_rules.yaml")
    else:
        rules_path = _save_upload(rules_up, suffix=Path(rules_up.name).suffix or ".yaml")

    with st.spinner("Analyzing traffic..."):
        result = analyze(pcap=pcap_path, log=log_path, rules_path=rules_path)

    st.success(f"Done. Events: {len(result.events)} | Findings: {len(result.findings)}")

    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("High", sum(1 for f in result.findings if f.severity == "high"))
    with col2:
        st.metric("Medium", sum(1 for f in result.findings if f.severity == "medium"))
    with col3:
        st.metric("Low", sum(1 for f in result.findings if f.severity == "low"))

    tabs = st.tabs(["Findings", "Events (first 200)", "Text report", "JSON report"])

    with tabs[0]:
        if not result.findings:
            st.info("No findings.")
        else:
            rows = []
            for f in result.findings:
                r = asdict(f)
                ev = r.pop("event", {})
                r.update(
                    {
                        "timestamp": ev.get("timestamp"),
                        "src_ip": ev.get("src_ip"),
                        "dst_ip": ev.get("dst_ip"),
                        "unit_id": ev.get("unit_id"),
                        "function_code": ev.get("function_code"),
                        "address": ev.get("address"),
                        "quantity": ev.get("quantity"),
                    }
                )
                rows.append(r)
            st.dataframe(rows, use_container_width=True, hide_index=True)

    with tabs[1]:
        rows = [asdict(e) for e in result.events[:200]]
        st.dataframe(rows, use_container_width=True, hide_index=True)

    txt = to_text(result)
    js = to_json(result)

    with tabs[2]:
        st.text_area("Report", txt, height=450)
        st.download_button("Download text report", data=txt, file_name="modbus_report.txt")

    with tabs[3]:
        st.code(js, language="json")
        st.download_button("Download JSON report", data=js, file_name="modbus_report.json")

else:
    st.info("Upload a PCAP/JSONL + rules, then click Analyze.")

