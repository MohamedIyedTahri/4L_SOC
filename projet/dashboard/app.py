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


def operations_page(df: pd.DataFrame) -> None:
    st.title('AutoSOC Operations Console')
    st.caption('Near real-time telemetry metrics and XGB anomaly scoring')

    if df.empty:
        st.warning('No time-series data available.')
        return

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
        st.markdown('<div class="metric-value">Stream-ready</div>', unsafe_allow_html=True)
        st.markdown('<div class="metric-hint">Use the refresh button in the sidebar to update the latest feed snapshot.</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

        if 'threat' in df.columns:
            threat_counts = df.tail(sample_rows).groupby('threat', as_index=False).size().sort_values('size', ascending=False)
            if not threat_counts.empty:
                fig2 = px.bar(threat_counts, x='threat', y='size', title='Latest Threat Mix')
                fig2.update_layout(height=320, margin=dict(l=10, r=10, t=50, b=10))
                st.plotly_chart(fig2, use_container_width=True)

    st.subheader('Latest Feed Snapshot')
    st.dataframe(df.tail(sample_rows), use_container_width=True, hide_index=True)


def llm_page() -> None:
    st.title('LLM Analysis Page')
    st.caption('Blast-radius aware architecture summary and AI-assisted assessment')

    config = load_default_config()
    openrouter_key = os.getenv('OPENROUTER_API_KEY', '').strip()
    openrouter_model = os.getenv('OPENROUTER_MODEL', 'openai/gpt-4o-mini')

    summary_left, summary_mid, summary_right = st.columns(3)
    summary_left.metric('Tracked Terms', len(ARCHITECTURE_TERMS))
    summary_mid.metric('Dependency Nodes', len(ARCHITECTURE_GRAPH))
    summary_right.metric('AI Ready', 'Yes' if bool(openrouter_key) else 'Fallback mode')

    if st.button('Run analysis layer'):
        with st.spinner('Generating LLM-ready assessment...'):
            result = run_analysis(
                config=config,
                architecture_profile=ARCHITECTURE_PROFILE,
                architecture_catalog=ARCHITECTURE_CATALOG,
                architecture_terms=ARCHITECTURE_TERMS,
                architecture_stack=ENTERPRISE_STACK,
                architecture_graph=ARCHITECTURE_GRAPH,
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


def main() -> None:
    inject_styles()
    st.sidebar.title('AutoSOC')
    st.sidebar.caption('CyberAI Hackathon PoC')

    page = st.sidebar.radio('Select view', ['Operations', 'LLM Analysis'])
    refresh = st.sidebar.button('Refresh snapshot')
    st.sidebar.markdown('---')
    st.sidebar.write('Data source: local CSV snapshots + optional OpenRouter analysis')

    if refresh:
        st.cache_data.clear()

    df = load_timeseries()

    if page == 'Operations':
        operations_page(df)
    else:
        llm_page()


if __name__ == '__main__':
    main()