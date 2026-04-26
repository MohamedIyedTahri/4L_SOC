# AutoSOC Analysis Layer

This package contains the modular implementation of the architecture source search notebook.

## Modules

- `config.py` - analysis configuration, default paths, and environment-facing settings.
- `text_processing.py` - HTML cleanup, full-text composition, and spaCy-based normalization.
- `sources.py` - local CSV loading and live feed collection from NVD, CISA KEV, Exploit-DB, and vendor advisories.
- `risk_scoring.py` - local vulnerability scoring, version/distribution context, and graph-ready feature generation.
- `graph.py` - dependency graph, propagation weights, exposure multipliers, and blast radius computation.
- `llm.py` - OpenRouter request/response handling and JSON extraction.
- `pipeline.py` - orchestration that ties together source collection, scoring, blast radius, and final reporting.

## Purpose

The notebook should become a thin execution layer that imports this package instead of holding the full implementation inline.

See `Methodology.md` for the ToR-aligned rationale, SOC workflow, and blast-radius scoring approach.

## Key design points

- Pre-AI scoring happens locally.
- Only top-ranked terms are passed into the AI layer.
- Blast radius is computed from a directed weighted graph.
- Version, distribution, exposure, and trust context are all preserved in the architecture profile.

## Suggested notebook usage

```python
from analysis_layer.config import load_default_config
from analysis_layer.pipeline import run_analysis

config = load_default_config()
result = run_analysis(
    config=config,
    architecture_profile=ARCHITECTURE_PROFILE,
    architecture_catalog=ARCHITECTURE_CATALOG,
    architecture_terms=ARCHITECTURE_TERMS,
    architecture_stack=ENTERPRISE_STACK,
    architecture_graph=ARCHITECTURE_GRAPH,
    openrouter_api_key=os.getenv('OPENROUTER_API_KEY', '').strip(),
)
```

## Next step

Move the notebook cells to call `run_analysis(...)` and display the returned dataframes and report objects.

## Compliance note

This package is designed for a defensive SOC PoC, using public or local intelligence sources and deterministic scoring before any AI-assisted summary.
