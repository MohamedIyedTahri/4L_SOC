import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px

# --- PAGE CONFIG ---
st.set_page_config(page_title="AutoSOC Enterprise Dashboard", layout="wide")
st.title("🛡️ AutoSOC: Autonomous AI Security Operations")

# --- SIDEBAR ---
st.sidebar.header("Platform Controls")
st.sidebar.info("Connected to: ThreatFox, URLhaus, MalwareBazaar")
refresh = st.sidebar.button("Refresh Intelligence")

# --- DATA LOADING (MOCK FOR POC) ---
@st.cache_data
def load_data():
    df = pd.DataFrame({
        'Source': ['ThreatFox', 'URLhaus', 'MalwareBazaar', 'ThreatFox', 'URLhaus'],
        'Threat': ['win.vidar', 'js.clearfake', 'win.nanocore', 'win.emotet', 'phishing'],
        'Risk_Score': [8.5, 7.2, 9.1, 8.8, 6.5],
        'Status': ['Active', 'Active', 'Blocked', 'Active', 'Mitigated']
    })
    return df

df = load_data()

# --- TOP METRICS ---
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Indicators", "145,014", "+12%")
col2.metric("Anomalies Detected", "42", "-5%")
col3.metric("Triage Automation", "88%", "+2%")
col4.metric("Avg. Risk Score", "7.8", "Critical")

# --- MAIN LAYOUT ---
t1, t2, t3 = st.tabs(["📊 Threat Intelligence", "🧠 AI Risk Agent", "🚨 ML Anomalies"])

with t1:
    st.subheader("Global Threat Feed Summary")
    fig = px.bar(df, x='Threat', y='Risk_Score', color='Source', title="Top Emerging Threats by Risk Score")
    st.plotly_chart(fig, use_container_width=True)
    st.dataframe(df, use_container_width=True)

with t2:
    st.subheader("AI-Powered Architectural Impact")
    cve_id = st.text_input("Enter CVE ID for AI Analysis", "CVE-2024-3400")
    if st.button("Analyze with OpenRouter"):
        st.info(f"🤖 AI Agent is analyzing {cve_id} against 7-tier architecture...")
        st.markdown(f"""
        ### 📊 Risk Summary for {cve_id}
        - **Impacted Tiers**: Network, Cloud Infrastructure
        - **MITRE Tactic**: Initial Access (TA0001)
        - **Business Risk**: 🔴 CRITICAL (Score: 15.0)
        
        ### 🛠️ Remediation Playbook
        1. [ ] Update Palo Alto Firewall signatures.
        2. [ ] Audit all VPN session logs for the last 24 hours.
        3. [ ] Isolate the impacted management interface.
        """)

with t3:
    st.subheader("Machine Learning Anomaly Detection")
    st.warning("🚨 3 High-Confidence Anomalies detected in Backend Traffic")
    chart_data = pd.DataFrame(np.random.randn(20, 3), columns=['Frontend', 'Backend', 'Database'])
    st.line_chart(chart_data)
    st.success("✅ 12 Anomalies automatically mitigated by AutoSOC Response Engine")

st.markdown("---")
st.caption("AutoSOC PoC v1.0 | ESPRIT CyberAI Hackathon 2026")
