# Analysis Layer Methodology

This document explains the reasoning behind the modular `analysis_layer` package used by the AutoSOC architecture source search notebook.

## ToR Alignment

This module is designed to support the CyberAI Hackathon Terms of Reference by covering the key expectations of the PoC:

- Data collection from multiple open sources and local datasets.
- Threat intelligence enrichment and contextual risk scoring.
- Modular and scalable architecture.
- AI-assisted analysis after deterministic local ranking.
- Exportable outputs for reporting and integration.
- Dashboard- and notebook-friendly workflows for a working demo.

The repository is intentionally structured so the notebook remains a thin demo layer while the reusable logic lives in importable Python modules.

## Why

The goal of this analysis layer is to help a SOC team move from simple alert generation to impact-aware decision making.

We do not just ask, "Does this term appear in threat intelligence?" We ask:

- Is the component actually exposed?
- Is the version relevant to known CVEs or active exploitation?
- Does the component sit on an important dependency path?
- How far could compromise spread through the environment?

That is why the notebook was refactored into a module-backed workflow. The modular design makes the pipeline easier to maintain, test, and tune without editing a large notebook cell every time the logic changes.

This also matches the hackathon requirement for a simplified but functional PoC: the code is small enough to demo in 12 hours, but structured enough to explain clearly in a technical report.

## What

The analysis layer performs the following steps:

1. Load local intelligence snapshots and live threat sources.
2. Normalize every source into a common record structure.
3. Search for architecture terms across the collected evidence.
4. Clean and lemmatize matched text for consistent ranking.
5. Score each term using version, distribution, exposure, and exploit context.
6. Propagate risk through a directed dependency graph to estimate blast radius.
7. Select only the highest-impact terms for the AI layer.
8. Produce a final decision report with a deterministic fallback if the LLM is unavailable.

### Scope mapping to the hackathon

- Data Collection Layer: `sources.py` ingests local CSV snapshots and live OSINT feeds.
- Threat Intelligence Engine: `search.py`, `risk_scoring.py`, and `text_processing.py` perform extraction, enrichment, and scoring.
- AI-Based Analysis: `llm.py` handles OpenRouter-based report generation.
- Correlation Engine: `graph.py` models dependency propagation and attack-path impact.
- Predictive Capability: blast radius and impact scoring approximate propagation and future operational impact.
- Visualization / Dashboard: the repository includes a Streamlit dashboard entry point for analyst-facing review.
- Integration Layer: the pipeline returns dataframes and JSON-ready reports, supporting CSV/JSON export.

### Core scoring ideas

- `risk_score` captures local relevance from evidence and context.
- `blast_radius_score` captures how far damage could propagate through dependencies.
- `impact_score = risk_score + blast_radius_score` is used to rank terms before AI review.

### Blast radius model

The graph-based model treats the architecture as a directed dependency network:

- Nodes represent services, platforms, and identities.
- Edges represent trust, deployment, or data-flow dependencies.
- Weighted propagation simulates how compromise can cascade.
- Exposure and trust level amplify or reduce spread.

This makes the system better at identifying cases where a lower-scored component can still have high operational impact because it connects to more critical services.

## Who

### Primary users

- SOC analysts who need a fast but defensible triage view.
- Incident responders who need to prioritize containment and mitigation.
- Platform and AppSec teams who need version-aware remediation targets.

### Internal roles in the workflow

- `sources.py` handles collection and normalization of intelligence sources.
- `text_processing.py` handles text cleanup, HTML stripping, and spaCy normalization.
- `search.py` handles architecture-term matching and embeddings.
- `risk_scoring.py` handles local scoring, version context, and pre-AI prioritization.
- `graph.py` handles dependency weights and blast radius propagation.
- `llm.py` handles OpenRouter calls and JSON parsing.
- `pipeline.py` orchestrates the full flow end to end.

### Other stakeholders

- Hackathon jurors who need a clear explanation of the architecture, workflow, and results.
- Team members responsible for the pitch, BMC, and demo narrative.

## Method choice

This approach was chosen because it balances speed, explainability, and operational usefulness:

- Deterministic scoring keeps the result reproducible.
- Version and exposure context prevent generic technologies from being over-escalated.
- Graph propagation adds attack-path awareness instead of scoring components in isolation.
- The AI layer is used only after the strongest candidates are already ranked locally.

This is a deliberate choice for a hackathon PoC: it keeps the demo understandable, reduces hallucination risk, and gives the team a defensible explanation for every score.

## Practical interpretation

A high `risk_score` means the component has strong direct evidence of relevance.
A high `blast_radius_score` means compromise of that node could spread widely.
A high `impact_score` means the component should move up the remediation queue.

In practice, this means SOC decisions should shift from:

- "What got mentioned in intel?"

to:

- "What is most likely to matter first if compromised?"

## Maintenance guidance

When deployment context changes, update the following together:

- `ARCHITECTURE_PROFILE`
- `ARCHITECTURE_GRAPH`
- `DEPENDENCY_WEIGHTS`
- `EXPOSURE_MULTIPLIERS`
- `TRUST_MULTIPLIERS`
- `TOP_TERMS_FOR_LLM`
- `BLAST_PROPAGATION_STEPS`

## Deliverables Support

The repository is meant to support the hackathon deliverables as follows:

- Functional PoC: notebooks and package modules provide the working demo.
- Technical report: this methodology file and the repo README explain architecture, workflow, tools, and modules.
- Business Model Canvas: not implemented in code, but the repo structure leaves room for a separate business artifact.
- Pitch: the notebooks and module outputs provide the material for the 5-minute concept and KPI summary.

## Compliance Notes

- The code relies on open-source Python tooling and free-tier/public data sources.
- The architecture is modular and easy to explain in a jury setting.
- No malicious payloads or offensive automation are required for the demo.
- The emphasis is on threat intelligence, correlation, and risk prioritization rather than exploitation.

If the scoring logic changes, keep the notebook, package code, and this document aligned so the workflow stays auditable and easy to explain.
