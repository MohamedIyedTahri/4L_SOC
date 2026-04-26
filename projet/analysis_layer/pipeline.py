from __future__ import annotations

import json
import os
from typing import Dict, Iterable, List, Tuple

import pandas as pd

from .config import AnalysisConfig
from .graph import DEPENDENCY_WEIGHTS, EXPOSURE_MULTIPLIERS, TRUST_MULTIPLIERS
from .llm import call_openrouter_chat
from .risk_scoring import run_scoring
from .sources import collect_sources
from .search import add_embeddings, search_architecture_terms
from .text_processing import clean_and_lemmatize


def build_system_prompt() -> str:
    return """You are a Tier-3 SOC Incident Lead and Threat Intelligence Analyst.

Produce a decision-grade report for the next 6 hours based on provided intelligence.

Critical rules:
- CVE, NVD, and KEV mentions are not proof of compromise by themselves.
- Do not escalate without explicit justification.
- Old CVEs are low priority unless there is active exploitation plus version and exposure alignment.

Risk and blast logic:
- Rank by impact_score where impact_score = risk_score + blast_radius_score.
- blast_radius_score is derived from directed weighted dependency propagation over multiple hops.
- AT_RISK requires exploitation signal, CVE linkage, version relevance, and exposed attack surface.
- PARTIALLY_EXPOSED means incomplete exploitability context.
- SAFE means weak or generic/non-actionable references.

Reason quality rule:
- Each term reason must include CVE relevance, exploit status, and exposure context.

Output strict valid JSON only (double quotes) with this exact structure:
{
  \"overall_status\": \"SAFE|PARTIALLY_EXPOSED|AT_RISK\",
  \"confidence\": \"low|medium|high\",
  \"one_sentence_summary\": \"string\",
  \"threat_outlook_next_6_hours\": \"string\",
  \"term_assessments\": [{\"term\": \"string\", \"status\": \"SAFE|PARTIALLY_EXPOSED|AT_RISK\", \"reason\": \"string\"}],
  \"action_plan_0_to_2_hours\": [{\"priority\": \"P1|P2|P3\", \"action\": \"specific executable step\", \"owner\": \"SOC|IR|NetOps|AppSec|Platform|IAM|Other\", \"expected_outcome\": \"string\"}],
  \"action_plan_2_to_6_hours\": [{\"priority\": \"P1|P2|P3\", \"action\": \"specific executable step\", \"owner\": \"SOC|IR|NetOps|AppSec|Platform|IAM|Other\", \"expected_outcome\": \"string\"}],
  \"watchlist_next_6_hours\": [\"string\"],
  \"blocking_assumptions\": [\"string\"]
}
"""


def build_user_prompt(architecture_profile, architecture_graph, dependency_weights, exposure_multipliers, trust_multipliers, blast_propagation_steps, architecture_stack, term_summary, source_summary, top_terms_risk_features, top_evidence, recommended_term_assessments, recommended_overall_status, time_horizon_hours=6, top_terms_limit=8):
    return json.dumps({
        'architecture_profile': architecture_profile,
        'architecture_graph': architecture_graph,
        'dependency_weights': {f'{src}->{dst}': weight for (src, dst), weight in dependency_weights.items()},
        'exposure_multipliers': exposure_multipliers,
        'trust_multipliers': trust_multipliers,
        'blast_propagation_steps': int(blast_propagation_steps),
        'architecture_stack': architecture_stack,
        'time_horizon_hours': time_horizon_hours,
        'top_terms_limit': int(top_terms_limit),
        'term_summary': term_summary,
        'source_summary': source_summary,
        'top_terms_risk_features': top_terms_risk_features,
        'top_evidence': top_evidence,
        'recommended_term_assessments': recommended_term_assessments,
        'recommended_overall_status': recommended_overall_status,
        'decision_rules': {
            'SAFE': 'No relevant exposure evidence or only generic informational references.',
            'PARTIALLY_EXPOSED': 'Relevant vulnerability signal exists, but exploitability context is incomplete.',
            'AT_RISK': 'Exploitation signal plus CVE relevance plus version relevance plus exposed attack surface are jointly present.'
        },
    }, indent=2)


def build_fallback_report(top_term_risk_features_df: pd.DataFrame, recommended_term_assessments: List[dict], top_terms_for_llm: int, top_evidence: List[dict], confidence: str):
    has_at_risk = any(item['status'] == 'AT_RISK' for item in recommended_term_assessments)
    has_partial = any(item['status'] == 'PARTIALLY_EXPOSED' for item in recommended_term_assessments)
    fallback_overall = 'AT_RISK' if has_at_risk else ('PARTIALLY_EXPOSED' if has_partial else 'SAFE')

    return {
        'overall_status': fallback_overall,
        'confidence': confidence,
        'one_sentence_summary': (
            f'Scoring was pre-computed with vulnerability plus dependency propagation blast radius; only top {top_terms_for_llm} impact-ranked terms were sent to AI.'
            if recommended_term_assessments else
            'No material exposure evidence was found for the tracked architecture terms.'
        ),
        'threat_outlook_next_6_hours': (
            'Prioritize mitigation by impact_score to reduce cascade risk across connected services.'
            if top_evidence else
            'No immediate acceleration expected from current evidence set.'
        ),
        'term_assessments': recommended_term_assessments,
        'action_plan_0_to_2_hours': [
            {
                'priority': 'P1',
                'action': 'Contain top impact_score nodes first and break their highest-weight outgoing dependencies.',
                'owner': 'SOC',
                'expected_outcome': 'Immediate reduction in multi-hop compromise potential.'
            },
            {
                'priority': 'P1',
                'action': 'Validate exploitable versions for top blast radius nodes and prioritize internet-facing and privileged trust paths.',
                'owner': 'Platform',
                'expected_outcome': 'Patch and isolation plan aligned to real propagation risk.'
            }
        ],
        'action_plan_2_to_6_hours': [
            {
                'priority': 'P2',
                'action': 'Deploy compensating controls on high-weight dependency edges and tighten service account permissions.',
                'owner': 'AppSec',
                'expected_outcome': 'Reduced lateral movement probability across critical paths.'
            },
            {
                'priority': 'P2',
                'action': 'Tune detections for attack paths traversing top-ranked graph edges and destination nodes.',
                'owner': 'IR',
                'expected_outcome': 'Higher fidelity detection for cascade-style compromise scenarios.'
            }
        ],
        'watchlist_next_6_hours': [
            'New KEV or exploit references touching high impact_score nodes.',
            'Dependency path changes that increase weights into crown-jewel services.',
            'Privileged identity misuse patterns on trust-amplified nodes.'
        ],
        'blocking_assumptions': [
            'Dependency graph and edge weights reflect current production flows.',
            'Component version, trust level, and exposure metadata are accurate and current.'
        ]
    }


def run_analysis(config: AnalysisConfig, architecture_profile, architecture_catalog, architecture_terms, architecture_stack, architecture_graph, dependency_weights=DEPENDENCY_WEIGHTS, exposure_multipliers=EXPOSURE_MULTIPLIERS, trust_multipliers=TRUST_MULTIPLIERS, openrouter_api_key: str = '', openrouter_model: str = 'openai/gpt-4o-mini'):
    sources_df = collect_sources(config.local_sources, config.nvd_api_url, config.exploit_db_rss_url, config.vendor_advisory_indexes, architecture_terms)
    if sources_df.empty:
        return {
            'sources_df': sources_df,
            'matches_df': pd.DataFrame(),
            'term_risk_features_df': pd.DataFrame(),
            'llm_report': {'overall_status': 'SAFE', 'confidence': 'low', 'one_sentence_summary': 'No sources collected.'},
        }

    from .sources import normalize_source_frame
    from .text_processing import build_full_text

    # Search architecture terms.
    matches_df = search_architecture_terms(sources_df, architecture_terms)
    matches_df = add_embeddings(matches_df, architecture_terms)

    from .text_processing import clean_and_lemmatize
    matches_df['clean_text'] = matches_df['matched_text'].fillna('').astype(str).map(clean_and_lemmatize) if not matches_df.empty else []

    try:
        from sentence_transformers import SentenceTransformer
        import numpy as np
        embedding_model = SentenceTransformer('all-MiniLM-L6-v2')
        if not matches_df.empty:
            term_embeddings = embedding_model.encode(architecture_terms, normalize_embeddings=True, show_progress_bar=False)
            term_lookup = {term: idx for idx, term in enumerate(architecture_terms)}
            match_embeddings = embedding_model.encode(matches_df['clean_text'].tolist(), normalize_embeddings=True, show_progress_bar=False)
            matches_df['embedding_vector'] = list(match_embeddings)
            matches_df['embedding_similarity'] = [float(np.dot(vec, term_embeddings[term_lookup[term]])) for vec, term in zip(match_embeddings, matches_df['matched_term'])]
    except Exception:
        if not matches_df.empty:
            from sklearn.feature_extraction.text import TfidfVectorizer
            tfidf_embedder = TfidfVectorizer(max_features=512, ngram_range=(1, 2))
            tfidf_matrix = tfidf_embedder.fit_transform(matches_df['clean_text'].tolist())
            matches_df['embedding_vector'] = list(tfidf_matrix.toarray())
            matches_df['embedding_similarity'] = 1.0

    term_risk_features_df = run_scoring(matches_df, architecture_terms, architecture_catalog, exposure_multipliers=exposure_multipliers, trust_multipliers=trust_multipliers, graph=architecture_graph, dep_weights=dependency_weights, steps=config.blast_propagation_steps)
    top_term_risk_features_df = term_risk_features_df.head(max(1, config.top_terms_for_llm)).copy()
    selected_terms = set(top_term_risk_features_df['term'].tolist())
    top_evidence = matches_df[matches_df['matched_term'].isin(selected_terms)].sort_values('embedding_similarity', ascending=False).head(20)[['matched_term', 'source', 'record_id', 'reference_url', 'clean_text', 'embedding_similarity']].to_dict(orient='records') if not matches_df.empty else []

    recommended_term_assessments = top_term_risk_features_df[[
        'term', 'recommended_status', 'recommended_reason', 'risk_score', 'blast_radius_score', 'blast_radius_band', 'impact_score'
    ]].rename(columns={'recommended_status': 'status', 'recommended_reason': 'reason'}).to_dict(orient='records')

    status_order = {'SAFE': 0, 'PARTIALLY_EXPOSED': 1, 'AT_RISK': 2}
    overall_status = max((row['status'] for row in recommended_term_assessments), key=lambda value: status_order.get(value, 0)) if recommended_term_assessments else 'SAFE'
    confidence = 'high' if len(top_evidence) >= 10 else ('medium' if len(top_evidence) >= 4 else 'low')

    if openrouter_api_key:
        from .llm import call_openrouter_chat
        llm_report = call_openrouter_chat(
            build_system_prompt(),
            build_user_prompt(
                architecture_profile,
                architecture_graph,
                dependency_weights,
                exposure_multipliers,
                trust_multipliers,
                config.blast_propagation_steps,
                architecture_stack,
                term_summary=matches_df.groupby('matched_term', dropna=False).size().reset_index(name='match_count').to_dict(orient='records') if not matches_df.empty else [],
                source_summary=matches_df.groupby('source', dropna=False).size().reset_index(name='match_count').to_dict(orient='records') if not matches_df.empty else [],
                top_terms_risk_features=top_term_risk_features_df.to_dict(orient='records'),
                top_evidence=top_evidence,
                recommended_term_assessments=recommended_term_assessments,
                recommended_overall_status=overall_status,
                time_horizon_hours=6,
                top_terms_limit=config.top_terms_for_llm,
            ),
            api_key=openrouter_api_key,
            model=openrouter_model,
            url=config.openrouter_url,
        )
    else:
        llm_report = None

    if llm_report is None or (isinstance(llm_report, dict) and llm_report.get('error')):
        llm_report = build_fallback_report(top_term_risk_features_df, recommended_term_assessments, config.top_terms_for_llm, top_evidence, confidence)

    return {
        'sources_df': sources_df,
        'matches_df': matches_df,
        'term_risk_features_df': term_risk_features_df,
        'top_term_risk_features_df': top_term_risk_features_df,
        'top_evidence': top_evidence,
        'recommended_term_assessments': recommended_term_assessments,
        'llm_report': llm_report,
        'overall_status': overall_status,
        'confidence': confidence,
    }
