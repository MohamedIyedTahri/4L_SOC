# Dashboard

This folder contains the lightweight Streamlit interface for the AutoSOC PoC.

## Views

- **Operations** - live metrics, threat volume, latest feed snapshot, and deployed XGB anomaly scoring.
- **LLM Analysis** - architecture analysis, impact-ranked terms, and the final LLM or fallback report.

## Run

From the repository root:

```bash
streamlit run projet/dashboard/app.py
```

## Notes

- The operations page uses the local XGB model artifacts in `projet/models`.
- The LLM page uses the modular analysis layer in `projet/analysis_layer`.
- The app is intended to stay lightweight and demo-friendly.