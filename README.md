# AutoSOC CyberAI Hackathon PoC

This repository contains a modular proof of concept for an AI-assisted SOC and threat-intelligence workflow built for the CyberAI Hackathon Terms of Reference.

## What is here

- Notebook-based demo workflows for analysis, assessment, and reporting.
- A modular Python package under `projet/analysis_layer` for source collection, scoring, graph propagation, and OpenRouter integration.
- A Streamlit dashboard entry point under `projet/dashboard`.
- Supporting data snapshots, model artifacts, and helper scripts.

## Why this repo is structured this way

The goal is to keep the PoC:

- easy to demo in a short hackathon timeline,
- modular enough to explain in a technical report,
- deterministic before the AI layer,
- and ready to be reviewed as a normal git repository.

## ToR coverage

| ToR area | How this repo addresses it |
| --- | --- |
| Data Collection Layer | Local CSV snapshots plus live OSINT feeds |
| Threat Intelligence Engine | NLP cleaning, enrichment, and scoring |
| AI-Based Analysis | OpenRouter-backed summary/report generation |
| Correlation Engine | Directed dependency graph and blast-radius propagation |
| Predictive Capability | Impact scoring and multi-hop propagation |
| Visualization / Dashboard | Streamlit dashboard entry points |
| Integration Layer | JSON/CSV-ready outputs from the pipeline |

## Main folders

- `projet/analysis_layer` - modular scoring and analysis package.
- `projet/core` - playbooks and response logic for the SOC demo.
- `projet/dashboard` - Streamlit dashboard app.
- `projet/data_gathering` - feed collectors and OSINT helpers.
- `projet/models` - model training and inference assets.
- notebook files in the repository root - demo and exploratory analysis.

## Quick start

1. Create or activate a Python virtual environment.
2. Install dependencies from `requirements.txt`.
3. Run the main notebook or a dashboard entry point.

Example:

```bash
python -m pip install -r requirements.txt
streamlit run projet/dashboard/app.py
```

## Notes for jury-facing delivery

- Keep the demo focused on one clear scenario.
- Show the local scoring first, then the AI summary.
- Emphasize that the LLM is only used after deterministic ranking.
- Explain blast radius as impact prediction across dependent services.

## Ethical boundaries

- No malicious payloads are needed or included.
- The repo is intended for defensive SOC and threat-intelligence use only.
- Public and open-source feeds are preferred.
