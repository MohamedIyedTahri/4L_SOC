from __future__ import annotations

import re
from typing import Dict, Iterable

import pandas as pd

from .graph import compute_blast_radius, DEPENDENCY_WEIGHTS, EXPOSURE_MULTIPLIERS, TRUST_MULTIPLIERS
from .text_processing import build_full_text


def get_arch_component(term, catalog: Dict[str, dict]):
    return catalog.get(str(term).lower(), {})


def normalize_exposure(value):
    text = str(value or '').strip().lower()
    if text in {'internet-facing', 'public', 'dmz'}:
        return 'internet-facing'
    if text in {'user-facing', 'vpn-exposed'}:
        return 'user-facing'
    if text in {'internal', 'private', 'backoffice'}:
        return 'internal'
    return 'unknown'


def parse_major_version(version_text):
    if not version_text:
        return None
    match = re.search(r'\d+', str(version_text))
    return match.group(0) if match else None


def derive_term_risk_features(matches: pd.DataFrame, terms: Iterable[str], catalog: Dict[str, dict]) -> pd.DataFrame:
    generic_terms = {'python', 'linux', 'windows', 'sql', 'node', 'node.js', 'github', 'gitlab', 'office'}
    features = []

    for term in terms:
        component = get_arch_component(term, catalog)
        zone = component.get('zone', 'Unknown')
        version = str(component.get('version', '')).strip()
        distribution = str(component.get('distribution', '')).strip()
        exposure = normalize_exposure(component.get('exposure', 'unknown'))
        trust_level = str(component.get('trust_level', 'unknown')).strip().lower()

        term_rows = matches[matches['matched_term'].astype(str).str.lower() == str(term).lower()].copy()
        has_matches = not term_rows.empty

        if has_matches:
            merged_text = ' '.join(
                term_rows['matched_text'].fillna('').astype(str).tolist() +
                term_rows['reference_url'].fillna('').astype(str).tolist() +
                term_rows['source'].fillna('').astype(str).tolist()
            ).lower()
            cve_hits = len(set(re.findall(r'cve-\d{4}-\d{4,7}', merged_text, flags=re.IGNORECASE)))
            kev_signal = term_rows['source'].fillna('').astype(str).str.contains('kev', case=False).any()
            exploit_signal = term_rows['source'].fillna('').astype(str).str.contains('exploit|threatfox|urlhaus|malware', case=False, regex=True).any()
            advisory_signal = term_rows['source'].fillna('').astype(str).str.contains('advisories|nvd|cve', case=False, regex=True).any()
            max_similarity = float(term_rows['embedding_similarity'].max()) if 'embedding_similarity' in term_rows.columns else 0.0
            match_count = int(len(term_rows))
        else:
            cve_hits = 0
            kev_signal = False
            exploit_signal = False
            advisory_signal = False
            max_similarity = 0.0
            match_count = 0

        version_known = bool(version and version.lower() not in {'unknown', 'latest', 'cloud'})
        version_hit = bool(version_known and re.search(re.escape(version), merged_text if has_matches else '', flags=re.IGNORECASE))
        major_version = parse_major_version(version)
        major_hit = bool(major_version and re.search(rf'\b{re.escape(major_version)}\b', merged_text if has_matches else ''))
        version_match_signal = version_hit or major_hit
        distro_match_signal = bool(distribution and distribution.lower() != 'unknown' and re.search(re.escape(distribution), merged_text if has_matches else '', flags=re.IGNORECASE))
        term_is_generic = str(term).lower() in generic_terms

        score = 0
        if kev_signal:
            score += 4
        if exploit_signal:
            score += 3
        if cve_hits > 0:
            score += 2
        if advisory_signal:
            score += 1
        if max_similarity >= 0.45:
            score += 1
        if match_count >= 3:
            score += 1
        if version_match_signal:
            score += 3
        if distro_match_signal:
            score += 1
        if exposure == 'internet-facing':
            score += 2
        elif exposure == 'user-facing':
            score += 1
        elif exposure == 'internal':
            score -= 1
        if term_is_generic and not version_match_signal:
            score -= 4

        at_risk_gate = (
            (kev_signal or exploit_signal)
            and cve_hits > 0
            and version_match_signal
            and exposure in {'internet-facing', 'user-facing'}
            and not term_is_generic
        )

        if at_risk_gate and score >= 8:
            status = 'AT_RISK'
        elif score >= 4:
            status = 'PARTIALLY_EXPOSED'
        else:
            status = 'SAFE'

        reason = (
            f"cve_relevance=cve_hits:{cve_hits},version_match:{version_match_signal}; "
            f"exploit_status=kev:{kev_signal},exploit_signal:{exploit_signal}; "
            f"exposure_context=zone:{zone},exposure:{exposure}; score={score}"
        )

        features.append({
            'term': term,
            'zone': zone,
            'version': version or 'unknown',
            'distribution': distribution or 'unknown',
            'exposure': exposure,
            'trust_level': trust_level if trust_level else 'unknown',
            'match_count': match_count,
            'max_similarity': round(max_similarity, 4),
            'cve_hits': cve_hits,
            'kev_signal': bool(kev_signal),
            'exploit_signal': bool(exploit_signal),
            'advisory_signal': bool(advisory_signal),
            'version_match_signal': bool(version_match_signal),
            'distro_match_signal': bool(distro_match_signal),
            'generic_term': bool(term_is_generic),
            'risk_score': int(score),
            'recommended_status': status,
            'recommended_reason': reason,
        })

    return pd.DataFrame(features)


def run_scoring(matches: pd.DataFrame, terms: Iterable[str], catalog: Dict[str, dict], exposure_multipliers=None, trust_multipliers=None, graph=None, dep_weights=None, steps: int = 3):
    exposure_multipliers = exposure_multipliers or EXPOSURE_MULTIPLIERS
    trust_multipliers = trust_multipliers or TRUST_MULTIPLIERS
    graph = graph or {}
    dep_weights = dep_weights or DEPENDENCY_WEIGHTS

    term_risk_features_df = derive_term_risk_features(matches, terms, catalog)
    term_risk_features_df = compute_blast_radius(
        term_risk_features_df,
        graph,
        dep_weights,
        exposure_multipliers,
        trust_multipliers,
        steps=steps,
    ).sort_values(
        ['impact_score', 'blast_radius_score', 'risk_score', 'match_count', 'max_similarity'],
        ascending=[False, False, False, False, False],
    )
    return term_risk_features_df
