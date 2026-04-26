# AutoSOC Project Package

This folder contains the operational code and supporting assets for the AutoSOC CyberAI hackathon PoC.

## Structure

- `analysis_layer` - modular threat-intelligence analysis, graph scoring, and OpenRouter orchestration.
- `core` - playbooks and response generation logic for the SOC demo experience.
- `dashboard` - Streamlit dashboard entry point.
- `data_gathering` - collectors and feed-specific helpers.
- `models` - training, inference, and methodology notes for the ML side of the PoC.
- `tests` - lightweight checks for core response behavior.

## Recommended usage

- Use the notebook in the repository root for the full analysis walkthrough.
- Use `analysis_layer` when you want reusable scoring or reporting logic.
- Use `dashboard/app.py` for a quick interactive demo.

## Documentation map

- `analysis_layer/Methodology.md` - detailed methodology and ToR alignment.
- `models/Methodology.md` - model training and feature engineering notes.
- `models/README.md` - model artifacts and usage overview.
