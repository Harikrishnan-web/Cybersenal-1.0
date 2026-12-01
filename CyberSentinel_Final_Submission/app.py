import os
import joblib
import numpy as np
import pandas as pd
import streamlit as st
from log_pipeline import parse_and_flag_logs

try:
    from google import genai
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False

st.set_page_config(page_title="CyberSentinel SOC Dashboard", page_icon="🛡️", layout="wide")

st.title("🛡️ CyberSentinel — AI-Based Cyber Threat Detection")
st.caption("University SOC Triage Prototype | Hybrid ML Detection + MITRE ATT&CK LLM Analyst Assistant")

# Sidebar Configuration
with st.sidebar:
    st.header("⚙️ Configuration")
    api_key = st.text_input("Gemini API Key (Optional for live LLM)", type="password", value=os.getenv("GEMINI_API_KEY", ""))
    st.info("If no API key is entered, CyberSentinel uses its built-in deterministic MITRE ATT&CK fallback templates so you can still demo offline.")
    st.markdown("---")
    st.markdown("**Human-in-the-Loop Policy:** All AI triage summaries require SOC analyst verification before firewall blocking or host isolation.")

# Load models safely
@st.cache_resource
def load_artifacts():
    rf = joblib.load("rf_model.pkl")
    lr = joblib.load("lr_model.pkl")
    iso = joblib.load("iso_model.pkl")
    scaler = joblib.load("scaler.pkl")
    return rf, lr, iso, scaler

if not os.path.exists("rf_model.pkl"):
    st.error("Models not found! Please run `python train_models.py` first.")
    st.stop()

rf_model, lr_model, iso_model, scaler = load_artifacts()

def generate_analyst_summary(alert_details: str, key: str) -> str:
    """Calls Gemini API to map alert to MITRE ATT&CK and draft an incident response summary."""
    prompt = f"""You are a Tier-2 SOC Security Analyst Assistant. Analyze the following security alert and provide:
1. **MITRE ATT&CK Mapping**: Technique ID and Name (e.g., T1110 Brute Force, T1046 Network Service Discovery, T1498 Network Denial of Service, T1071 Application Layer Protocol).
2. **Incident Summary**: A concise 2-sentence explanation of what happened.
3. **Recommended Next Steps**: 3 actionable containment/investigation steps for the human analyst.

Alert Data:
{alert_details}
"""
    if key and GENAI_AVAILABLE:
        try:
            client = genai.Client(api_key=key)
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
            )
            return response.text
        except Exception as e:
            return f"⚠️ Gemini API Error ({e}). Falling back to offline template.\n\n" + offline_mitre_fallback(alert_details)
    return offline_mitre_fallback(alert_details)

def offline_mitre_fallback(alert_details: str) -> str:
    lower = alert_details.lower()
    if "brute" in lower or "failed password" in lower:
        return (
            "**1. MITRE ATT&CK Mapping:** T1110 - Brute Force (Credential Access)\n\n"
            "**2. Incident Summary:** Multiple consecutive failed SSH authentication attempts were detected from a single external IP address, indicating an automated password-guessing attack against privileged accounts.\n\n"
            "**3. Recommended Next Steps:**\n"
            "- Verify whether any authentication attempt succeeded from the source IP.\n"
            "- Temporarily block the offending source IP at the perimeter firewall pending human review.\n"
            "- Enforce SSH key-only authentication and disable root login."
        )
    elif "port scan" in lower or "ufw block" in lower:
        return (
            "**1. MITRE ATT&CK Mapping:** T1046 - Network Service Discovery (Discovery)\n\n"
            "**2. Incident Summary:** Rapid connection attempts across multiple closed destination ports were blocked by the host firewall, indicating active network reconnaissance.\n\n"
            "**3. Recommended Next Steps:**\n"
            "- Correlate the source IP against campus vulnerability scanner allowlists.\n"
            "- Monitor for follow-up exploitation attempts on open ports (e.g., 22, 443).\n"
            "- Apply rate-limiting rules on edge routers if scanning persists."
        )
    elif "ddos" in lower or "syn_flood" in lower:
        return (
            "**1. MITRE ATT&CK Mapping:** T1498 - Network Denial of Service (Impact)\n\n"
            "**2. Incident Summary:** A high-rate SYN packet flood with abnormal connection counts was detected targeting internal infrastructure, threatening service availability.\n\n"
            "**3. Recommended Next Steps:**\n"
            "- Enable SYN cookies and upstream DDoS mitigation filtering.\n"
            "- Check server CPU and connection-table saturation metrics.\n"
            "- Coordinate with the university ISP if volumetric traffic saturates the uplink."
        )
    else:
        return (
            "**1. MITRE ATT&CK Mapping:** T1071 - Application Layer Protocol / C2 Beaconing (Command and Control)\n\n"
            "**2. Incident Summary:** Regular, periodic outbound connections with uniform payload sizes were observed, matching command-and-control (C2) malware beaconing behavior.\n\n"
            "**3. Recommended Next Steps:**\n"
            "- Quarantine the affected endpoint (`LAB-PC-04`) from the campus network after analyst confirmation.\n"
            "- Inspect running processes and scheduled tasks on the host.\n"
            "- Block the destination C2 IP/domain in DNS and proxy logs."
        )

tab1, tab2, tab3 = st.tabs(["📡 Network Flow Detection (ML)", "📜 System Log Pipeline", "📊 Model Benchmarks & 10-Scenario Audit"])

with tab1:
    st.subheader("Hybrid Supervised + Unsupervised Network Traffic Analysis")
    uploaded_csv = st.file_uploader("Upload Network Flow CSV (or use default generated dataset)", type=["csv"])
    df_net = pd.read_csv(uploaded_csv) if uploaded_csv else pd.read_csv("network_traffic_dataset.csv").head(100)

    features = ["duration", "src_bytes", "dst_bytes", "failed_logins", "conn_count", "syn_error_rate"]
    X_scaled = scaler.transform(df_net[features])

    df_net["RF_Pred"] = rf_model.predict(X_scaled)
    df_net["LR_Pred"] = lr_model.predict(X_scaled)
    df_net["IsoForest_Anomaly"] = np.where(iso_model.predict(X_scaled) == -1, 1, 0)
    df_net["Risk_Score"] = (df_net["RF_Pred"] * 50) + (df_net["LR_Pred"] * 25) + (df_net["IsoForest_Anomaly"] * 25)
    df_net["Severity"] = pd.cut(df_net["Risk_Score"], bins=[-1, 20, 50, 75, 100], labels=["Low", "Medium", "High", "Critical"])

    col1, col2, col3 = st.columns(3)
    col1.metric("Flows Analyzed", len(df_net))
    col2.metric("High/Critical Alerts", int((df_net["Risk_Score"] >= 50).sum()))
    col3.metric("Unsupervised Anomalies", int(df_net["IsoForest_Anomaly"].sum()))

    st.dataframe(df_net.sort_values(by="Risk_Score", ascending=False), use_container_width=True)

with tab2:
    st.subheader("System Log Parser & LLM SOC Analyst Assistant")
    uploaded_log = st.file_uploader("Upload .log file (or use sample_system.log)", type=["log", "txt"])
    if uploaded_log:
        raw_lines = uploaded_log.read().decode("utf-8").splitlines()
    else:
        with open("sample_system.log") as f:
            raw_lines = f.read().splitlines()

    df_logs = parse_and_flag_logs(raw_lines)
    flagged = df_logs[df_logs["is_suspicious"] == True].copy()

    st.write(f"**Parsed {len(df_logs)} log entries — Flagged {len(flagged)} suspicious security events:**")
    st.dataframe(flagged, use_container_width=True)

    if not flagged.empty:
        selected_idx = st.selectbox(
            "Select a flagged alert to investigate with AI Analyst Assistant:",
            flagged.index,
            format_func=lambda idx: f"[{flagged.loc[idx, 'severity']}] {flagged.loc[idx, 'threat_type']} — {flagged.loc[idx, 'src_ip']} ({flagged.loc[idx, 'timestamp']})"
        )
        selected_row = flagged.loc[selected_idx]
        alert_text = f"Timestamp: {selected_row['timestamp']} | Severity: {selected_row['severity']} | Threat: {selected_row['threat_type']} | Source IP: {selected_row['src_ip']} | Raw Log: {selected_row['raw_log']}"

        if st.button("🤖 Generate MITRE ATT&CK Triage & Incident Report"):
            with st.spinner("Analyzing threat context..."):
                report = generate_analyst_summary(alert_text, api_key)
                st.markdown("### 📋 Draft Incident Report")
                st.markdown(report)
                st.download_button(
                    label="⬇️ Export Incident Report (.txt)",
                    data=f"CYBERSENTINEL INCIDENT REPORT\n{'='*40}\n{alert_text}\n\n{report}\n\n[HUMAN ANALYST SIGN-OFF REQUIRED]",
                    file_name=f"incident_report_{selected_idx}.txt",
                    mime="text/plain"
                )

with tab3:
    st.subheader("10-Scenario Evaluation & Adversarial Stress Test")
    if os.path.exists("test_scenarios_answer_key.csv"):
        st.dataframe(pd.read_csv("test_scenarios_answer_key.csv"), use_container_width=True)
    else:
        st.info("Run `python evaluate_scenarios.py` to generate the 10-scenario evaluation table.")
