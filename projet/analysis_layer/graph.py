from __future__ import annotations

from typing import Dict, Iterable, Tuple

import pandas as pd


EXPOSURE_MULTIPLIERS = {
    'internet-facing': 1.4,
    'user-facing': 1.15,
    'internal': 0.9,
    'unknown': 1.0,
}

TRUST_MULTIPLIERS = {
    'root-admin': 1.0,
    'service-account': 0.7,
    'user-session': 0.4,
    'unknown': 0.5,
}

DEPENDENCY_WEIGHTS = {
    ('Internet', 'Palo Alto'): 1.0,
    ('Internet', 'GlobalProtect'): 1.0,
    ('Internet', 'Nginx'): 1.0,
    ('Palo Alto', 'GlobalProtect'): 0.8,
    ('Palo Alto', 'Nginx'): 0.7,
    ('GlobalProtect', 'Nginx'): 0.7,
    ('GlobalProtect', 'FastAPI'): 0.8,
    ('GlobalProtect', 'Jenkins'): 0.6,
    ('Nginx', 'FastAPI'): 0.9,
    ('Nginx', 'Node'): 0.7,
    ('FastAPI', 'PostgreSQL'): 0.9,
    ('FastAPI', 'Redis'): 0.8,
    ('FastAPI', 'Docker'): 0.6,
    ('Node', 'PostgreSQL'): 0.7,
    ('Node', 'Redis'): 0.7,
    ('Docker', 'FastAPI'): 0.6,
    ('Docker', 'Redis'): 0.5,
    ('Jenkins', 'Docker'): 0.8,
    ('Jenkins', 'GitLab'): 0.7,
    ('GitLab', 'PostgreSQL'): 0.9,
    ('GitLab', 'Redis'): 0.7,
    ('GitLab', 'Jenkins'): 0.6,
    ('PostgreSQL', 'FastAPI'): 0.5,
    ('Redis', 'FastAPI'): 0.5,
    ('Redis', 'Node'): 0.5,
    ('Windows', 'GitHub'): 0.4,
    ('Windows', 'Office'): 0.3,
    ('Windows', 'GlobalProtect'): 0.4,
    ('Linux', 'Docker'): 0.6,
    ('Linux', 'GitLab'): 0.5,
    ('Linux', 'Jenkins'): 0.5,
    ('Office', 'Windows'): 0.3,
    ('Office', 'GitHub'): 0.4,
    ('GitHub', 'GitLab'): 0.4,
    ('GitHub', 'Jenkins'): 0.3,
}


def score_to_blast_band(value: float) -> str:
    if value <= 5:
        return 'localized_impact'
    if value <= 15:
        return 'service_level_impact'
    if value <= 30:
        return 'multi_service_compromise'
    return 'potential_system_wide_breach'


def compute_blast_radius(features_df: pd.DataFrame, graph: Dict[str, Iterable[str]], dep_weights: Dict[Tuple[str, str], float], exposure_multipliers: Dict[str, float], trust_multipliers: Dict[str, float], steps: int = 3) -> pd.DataFrame:
    node_rows = features_df.copy()
    node_rows['node'] = node_rows['term']
    node_rows['base_risk'] = node_rows['risk_score'].astype(float) * node_rows['exposure'].map(exposure_multipliers).fillna(1.0)

    base_risk = {row['node']: float(row['base_risk']) for _, row in node_rows.iterrows()}
    trust_factor = {
        row['node']: float(trust_multipliers.get(str(row.get('trust_level', 'unknown')).lower(), trust_multipliers['unknown']))
        for _, row in node_rows.iterrows()
    }

    all_nodes = set(base_risk.keys())
    for src, dst_list in graph.items():
        all_nodes.add(src)
        for dst in dst_list:
            all_nodes.add(dst)

    for node in all_nodes:
        base_risk.setdefault(node, 0.0)
        trust_factor.setdefault(node, trust_multipliers['unknown'])

    current_scores = dict(base_risk)
    for _ in range(max(1, steps)):
        next_scores = dict(base_risk)
        for src, dst_list in graph.items():
            src_value = current_scores.get(src, 0.0)
            src_trust = trust_factor.get(src, trust_multipliers['unknown'])
            for dst in dst_list:
                dep_w = float(dep_weights.get((src, dst), 0.5))
                propagated = dep_w * src_value * src_trust
                next_scores[dst] = next_scores.get(dst, 0.0) + propagated
        current_scores = next_scores

    blast_rows = []
    for node, score in current_scores.items():
        blast_rows.append({
            'term': node,
            'blast_radius_score': round(float(score), 3),
            'blast_radius_band': score_to_blast_band(float(score)),
        })

    blast_df = pd.DataFrame(blast_rows)
    result = node_rows.merge(blast_df, on='term', how='left')
    result['blast_radius_score'] = result['blast_radius_score'].fillna(0.0)
    result['blast_radius_band'] = result['blast_radius_band'].fillna('localized_impact')
    result['impact_score'] = (result['risk_score'].astype(float) + result['blast_radius_score']).round(3)
    return result
