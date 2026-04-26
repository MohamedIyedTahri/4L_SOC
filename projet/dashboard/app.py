from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st

PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR))

from analysis_layer.config import load_default_config
from analysis_layer.pipeline import run_analysis
from analysis_layer.profile import ARCHITECTURE_CATALOG, ARCHITECTURE_GRAPH, ARCHITECTURE_PROFILE, ARCHITECTURE_TERMS, ENTERPRISE_STACK
from models.inference import extract_all_16_features, load_assets
from data_gathering.threatfox import fetch_historical_ips_timeseries
from data_gathering.urlhaus import fetch_historical_urls_timeseries


st.set_page_config(page_title='AutoSOC Dashboard', layout='wide')


def inject_styles() -> None:
    st.markdown(
        """
        <style>
        [data-testid="stAppViewContainer"] {
            background:
                radial-gradient(circle at top left, rgba(0, 255, 224, 0.16), transparent 24%),
                radial-gradient(circle at top right, rgba(0, 136, 255, 0.14), transparent 22%),
                linear-gradient(180deg, #06111f 0%, #05070d 100%);
        }

        .block-container {
            max-width: 1400px;
            padding-top: 1.5rem;
            padding-bottom: 2rem;
        }

        h1, h2, h3 {
            color: #dffcff;
        }

        .soft-card {
            background: rgba(10, 17, 30, 0.76);
            border: 1px solid rgba(0, 255, 224, 0.14);
            border-radius: 18px;
            padding: 1rem 1.2rem;
            box-shadow: 0 0 24px rgba(0, 255, 224, 0.08);
        }

        .metric-label {
            font-size: 0.8rem;
            letter-spacing: 0.12em;
            text-transform: uppercase;
            color: #7ee7ff;
        }

        .metric-value {
            font-size: 2rem;
            font-weight: 700;
            color: #ffffff;
        }

        .metric-hint {
            color: #b5c8d8;
            font-size: 0.92rem;
        }

        .stButton button {
            background: linear-gradient(90deg, #00ffe0, #0088ff);
            color: #041018;
            border: none;
            border-radius: 10px;
            font-weight: 700;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


@st.cache_data(ttl=60)
def load_timeseries() -> pd.DataFrame:
    yearly = pd.read_csv(PROJECT_DIR / 'historical_intel_yearly.csv') if (PROJECT_DIR / 'historical_intel_yearly.csv').exists() else pd.DataFrame()
    top3 = pd.read_csv(PROJECT_DIR / 'historical_intel_top3.csv') if (PROJECT_DIR / 'historical_intel_top3.csv').exists() else pd.DataFrame()

    frames = []
    for df in (yearly, top3):
        if df.empty:
            continue
        frame = df.copy()
        if 'timestamp' in frame.columns:
            frame['timestamp'] = pd.to_datetime(frame['timestamp'], errors='coerce', utc=True)
        if 'date' in frame.columns:
            frame['date'] = pd.to_datetime(frame['date'], errors='coerce')
        frames.append(frame)

    if not frames:
        return pd.DataFrame()

    combined = pd.concat(frames, ignore_index=True, sort=False)
    if 'timestamp' in combined.columns:
        combined = combined.sort_values('timestamp')
    elif 'date' in combined.columns:
        combined = combined.sort_values('date')
    return combined


@st.cache_data(ttl=25)
def fetch_live_stream() -> pd.DataFrame:
    df_tf = fetch_historical_ips_timeseries()
    df_uh = fetch_historical_urls_timeseries()
    
    frames = []
    if not df_tf.empty:
        frames.append(df_tf)
    if not df_uh.empty:
        frames.append(df_uh)
        
    if not frames:
        return pd.DataFrame()
        
    combined = pd.concat(frames, ignore_index=True, sort=False)
    if 'timestamp' in combined.columns:
        combined['timestamp'] = pd.to_datetime(combined['timestamp'], errors='coerce', utc=True)
        combined = combined.sort_values('timestamp', ascending=False)
    return combined


@st.cache_resource
def get_xgb_assets():
    return load_assets()


def score_indicator(indicator: str):
    scaler, vec, svd, final_names, xgb_model, model_ae = get_xgb_assets()
    features = extract_all_16_features(indicator, vec, svd)
    ordered = np.array([features[name] for name in final_names]).reshape(1, -1)
    scaled = scaler.transform(ordered).astype(np.float32)
    xgb_prob = float(xgb_model.predict_proba(scaled)[0, 1])

    import torch

    with torch.no_grad():
        recon = model_ae(torch.FloatTensor(scaled))
        ae_error = float(torch.mean((torch.FloatTensor(scaled) - recon) ** 2).item())

    return xgb_prob, ae_error, features


@st.fragment(run_every="30s")
def operations_page() -> None:
    df_hist = load_timeseries()
    df_live = fetch_live_stream()

    frames = [f for f in (df_hist, df_live) if not f.empty]
    if not frames:
        st.warning('No time-series data available.')
        return

    df = pd.concat(frames, ignore_index=True)
    if 'timestamp' in df.columns:
        # Keep latest update for any duplicate IOCs
        df = df.drop_duplicates(subset=['value', 'timestamp'], keep='last')
        df = df.sort_values('timestamp')

    st.title('AutoSOC Operations Console')
    st.caption('Real-time telemetry metrics and live XGB anomaly scoring')


    latest_ts = None
    if 'timestamp' in df.columns and df['timestamp'].notna().any():
        latest_ts = df['timestamp'].dropna().max()
    elif 'date' in df.columns and df['date'].notna().any():
        latest_ts = df['date'].dropna().max()

    total_events = len(df)
    unique_threats = df['threat'].nunique() if 'threat' in df.columns else 0
    unique_sources = df['source'].nunique() if 'source' in df.columns else 0
    latest_value = df['value'].iloc[-1] if 'value' in df.columns and not df.empty else 'n/a'

    c1, c2, c3, c4 = st.columns(4)
    c1.metric('Events', f'{total_events:,}', 'live window')
    c2.metric('Unique Threats', f'{unique_threats:,}', 'from feeds')
    c3.metric('Sources', f'{unique_sources:,}', 'OSINT + snapshots')
    c4.metric('Latest Sample', str(latest_value), latest_ts.strftime('%Y-%m-%d %H:%M UTC') if latest_ts is not None and hasattr(latest_ts, 'strftime') else 'recent')

    trend_df = df.copy()
    if 'timestamp' in trend_df.columns:
        trend_df = trend_df.dropna(subset=['timestamp'])
        trend_df['bucket'] = trend_df['timestamp'].dt.floor('15min')
        trend = trend_df.groupby('bucket', as_index=False).size().rename(columns={'size': 'events'})
        fig = px.line(trend, x='bucket', y='events', title='Incoming Threat Volume (15-minute buckets)', markers=True)
        fig.update_layout(height=360, margin=dict(l=10, r=10, t=50, b=10))
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info('No timestamp column found for trend visualization.')

    st.subheader('XGB Anomaly Scoring')
    left, right = st.columns([1.1, 0.9])

    with left:
        indicator = st.text_input('Indicator / domain / IOC', value=str(latest_value), help='Enter a raw indicator to score with the deployed XGB model.')
        col_a, col_b = st.columns(2)
        with col_a:
            run_single = st.button('Predict anomaly')
        with col_b:
            sample_rows = st.slider('Rows to preview', 10, 100, 25, step=5)

        if run_single:
            try:
                xgb_prob, ae_error, features = score_indicator(indicator)
                risk_label = 'ANOMALY' if xgb_prob >= 0.8 or ae_error >= 0.1 else 'NORMAL'

                m1, m2, m3 = st.columns(3)
                m1.metric('XGB Threat Probability', f'{xgb_prob * 100:.2f}%')
                m2.metric('AE Reconstruction Error', f'{ae_error:.4f}')
                m3.metric('Decision', risk_label)

                st.write('Feature snapshot')
                feature_frame = pd.DataFrame([features]).T.rename(columns={0: 'value'})
                st.dataframe(feature_frame, use_container_width=True)

                if risk_label == 'ANOMALY':
                    st.error('High-confidence anomaly detected by the deployed model.')
                else:
                    st.success('No anomaly detected by the deployed model.')
            except Exception as exc:
                st.error(f'Prediction failed: {exc}')

    with right:
        st.markdown('<div class="soft-card">', unsafe_allow_html=True)
        st.markdown('<div class="metric-label">Realtime window</div>', unsafe_allow_html=True)
        st.markdown('<div class="metric-value">LIVE STREAM</div>', unsafe_allow_html=True)
        st.markdown('<div class="metric-hint">Data automatically refreshes every 30s.</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

        if 'threat' in df.columns:
            threat_counts = df.tail(sample_rows).groupby('threat', as_index=False).size().sort_values('size', ascending=False)
            if not threat_counts.empty:
                fig2 = px.bar(threat_counts, x='threat', y='size', title='Latest Threat Mix')
                fig2.update_layout(height=320, margin=dict(l=10, r=10, t=50, b=10))
                st.plotly_chart(fig2, use_container_width=True)

    st.subheader('Live Feed Snapshot & ML Scoring')
    recent_feed = df.tail(sample_rows).copy()
    
    # Apply live scoring
    if 'value' in recent_feed.columns:
        scores = []
        labels = []
        for val in recent_feed['value']:
            try:
                prob, ae_error, _ = score_indicator(str(val))
                scores.append(f"{prob*100:.1f}%")
                labels.append("🚨 ANOMALY" if prob >= 0.8 else "✅ NORMAL")
            except Exception:
                scores.append("N/A")
                labels.append("N/A")
        recent_feed['xgb_threat'] = scores
        recent_feed['decision'] = labels
    
    st.dataframe(recent_feed, use_container_width=True, hide_index=True)



def llm_page() -> None:
    st.title('LLM Analysis Page')
    st.caption('Blast-radius aware architecture summary and AI-assisted assessment')

    config = load_default_config()
    openrouter_key = os.getenv('OPENROUTER_API_KEY', '').strip()
    openrouter_model = os.getenv('OPENROUTER_MODEL', 'openai/gpt-4o-mini')

    st.markdown("### Architecture Definition")
    custom_arch_input = st.text_area("Define your architecture components (comma-separated)", value=", ".join(ARCHITECTURE_TERMS))
    
    custom_terms = [t.strip() for t in custom_arch_input.split(',') if t.strip()]
    
    custom_catalog = {}
    custom_profile = {'Custom': []}
    custom_graph = {}
    
    for term in custom_terms:
        term_lower = term.lower()
        if term_lower in ARCHITECTURE_CATALOG:
            custom_catalog[term_lower] = ARCHITECTURE_CATALOG[term_lower]
            custom_profile['Custom'].append(ARCHITECTURE_CATALOG[term_lower])
        else:
            new_comp = {'name': term, 'version': 'unknown', 'distribution': 'unknown', 'exposure': 'internal', 'trust_level': 'service-account', 'zone': 'Custom'}
            custom_catalog[term_lower] = new_comp
            custom_profile['Custom'].append(new_comp)
            
        if term in ARCHITECTURE_GRAPH:
            custom_graph[term] = [target for target in ARCHITECTURE_GRAPH[term] if target in custom_terms]
        else:
            custom_graph[term] = []
            
    custom_stack = {'Custom': custom_terms}

    summary_left, summary_mid, summary_right = st.columns(3)
    summary_left.metric('Tracked Terms', len(custom_terms))
    summary_mid.metric('Dependency Nodes', len(custom_graph))
    summary_right.metric('AI Ready', 'Yes' if bool(openrouter_key) else 'Fallback mode')

    if st.button('Run analysis layer'):
        with st.spinner('Generating LLM-ready assessment...'):
            result = run_analysis(
                config=config,
                architecture_profile=custom_profile,
                architecture_catalog=custom_catalog,
                architecture_terms=custom_terms,
                architecture_stack=custom_stack,
                architecture_graph=custom_graph,
                openrouter_api_key=openrouter_key,
                openrouter_model=openrouter_model,
            )

        st.subheader('Impact-ranked terms')
        st.dataframe(result['top_term_risk_features_df'].head(10), use_container_width=True, hide_index=True)

        st.subheader('AI / fallback report')
        st.json(result['llm_report'])

        st.subheader('Top evidence')
        st.dataframe(pd.DataFrame(result['top_evidence']), use_container_width=True, hide_index=True)
    else:
        st.info('Press the button to generate the architecture analysis report.')

    st.markdown('### Why this page exists')
    st.write('This page shows the architecture-analysis LLM layer separately from the operations view so the demo clearly distinguishes local scoring, blast-radius ranking, and final narrative output.')


def bmc_page() -> None:
    st.title('Business Model Canvas (BMC)')
    st.caption('AutoSOC: Commercialization and Value Architecture')

    st.markdown("""
    <style>
    .bmc-box {
        background: rgba(10, 17, 30, 0.76);
        border: 1px solid rgba(0, 136, 255, 0.3);
        border-radius: 10px;
        padding: 1rem;
        height: 100%;
        margin-bottom: 1rem;
    }
    .bmc-title {
        color: #00ffe0;
        font-weight: bold;
        text-transform: uppercase;
        font-size: 0.9rem;
        margin-bottom: 0.5rem;
    }
    </style>
    """, unsafe_allow_html=True)

    # Top Row: 5 columns
    c1, c2, c3, c4, c5 = st.columns(5)
    
    with c1:
        st.markdown('<div class="bmc-box"><div class="bmc-title">Key Partners</div>'
                    '<ul><li>Threat Intel Providers (ThreatFox, URLhaus)</li>'
                    '<li>Cloud Infrastructure Providers</li>'
                    '<li>LLM API Providers (OpenRouter)</li>'
                    '<li>Cybersecurity Consultancies</li></ul></div>', unsafe_allow_html=True)
                    
    with c2:
        st.markdown('<div class="bmc-box"><div class="bmc-title">Key Activities</div>'
                    '<ul><li>AI Model Training & Tuning</li>'
                    '<li>Continuous Threat Feed Ingestion</li>'
                    '<li>Platform Maintenance</li>'
                    '<li>R&D in Anomaly Detection</li></ul></div>', unsafe_allow_html=True)
        st.markdown('<div class="bmc-box"><div class="bmc-title">Key Resources</div>'
                    '<ul><li>Proprietary Machine Learning Models</li>'
                    '<li>Historical Threat Datasets</li>'
                    '<li>Cloud Compute Infrastructure</li></ul></div>', unsafe_allow_html=True)

    with c3:
        st.markdown('<div class="bmc-box" style="height: 95%;"><div class="bmc-title">Value Propositions</div>'
                    '<ul><li><b>Alert Triage Automation:</b> Reduces SOC operational costs by filtering 99% of benign noise using deterministic mathematical evaluation.</li>'
                    '<li><b>Accelerated MTTR:</b> Translates complex blast-radius calculations into instant, actionable incident response playbooks using LLMs.</li>'
                    '<li><b>Predictive Security:</b> Detects zero-day and highly obfuscated (DGA) threats before signature-based firewalls react.</li></ul></div>', unsafe_allow_html=True)

    with c4:
        st.markdown('<div class="bmc-box"><div class="bmc-title">Customer Relationships</div>'
                    '<ul><li>Automated Tier-1/Tier-3 Assistance</li>'
                    '<li>Dedicated Technical Success Managers</li>'
                    '<li>Self-Serve API Documentation</li></ul></div>', unsafe_allow_html=True)
        st.markdown('<div class="bmc-box"><div class="bmc-title">Channels</div>'
                    '<ul><li>Direct B2B Enterprise Sales</li>'
                    '<li>API Marketplaces</li>'
                    '<li>Cybersecurity Conferences</li></ul></div>', unsafe_allow_html=True)

    with c5:
        st.markdown('<div class="bmc-box"><div class="bmc-title">Customer Segments</div>'
                    '<ul><li>Mid-to-Large Enterprises</li>'
                    '<li>Managed Security Service Providers (MSSPs)</li>'
                    '<li>Internal Security Operation Centers (SOCs)</li>'
                    '<li>Government / Critical Infrastructure</li></ul></div>', unsafe_allow_html=True)

    # Bottom Row: 2 columns
    b1, b2 = st.columns(2)
    
    with b1:
        st.markdown('<div class="bmc-box"><div class="bmc-title">Cost Structure</div>'
                    '<ul><li>LLM Inference API Costs</li>'
                    '<li>Cloud Hosting and GPU Compute</li>'
                    '<li>Data Science and Engineering Salaries</li>'
                    '<li>Customer Acquisition Cost (CAC)</li></ul></div>', unsafe_allow_html=True)
                    
    with b2:
        st.markdown('<div class="bmc-box"><div class="bmc-title">Revenue Streams</div>'
                    '<ul><li><b>SaaS Subscription:</b> Tiered monthly pricing based on the volume of processed threat indicators.</li>'
                    '<li><b>API Licensing:</b> Monetizing the proprietary XGBoost anomaly probability scores for integration into third-party SIEMs.</li>'
                    '<li><b>Enterprise On-Prem:</b> Premium deployment for isolated, air-gapped environments.</li></ul></div>', unsafe_allow_html=True)

def main() -> None:
    inject_styles()
    st.sidebar.title('AutoSOC')
    st.sidebar.caption('CyberAI Hackathon PoC')

    page = st.sidebar.radio('Select view', ['Operations', 'LLM Analysis', 'Business Model Canvas'])
    refresh = st.sidebar.button('Refresh snapshot')
    st.sidebar.markdown('---')
    st.sidebar.write('Data source: local CSV snapshots + optional OpenRouter analysis')

    if refresh:
        st.cache_data.clear()
        st.rerun()

    if page == 'Operations':
        operations_page()
    elif page == 'LLM Analysis':
        llm_page()
    else:
        bmc_page()


if __name__ == '__main__':
    main()