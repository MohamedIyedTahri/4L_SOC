from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Tuple


@dataclass(frozen=True)
class AnalysisConfig:
    base_dir: Path = Path('/home/iyedpc1/hackathon2026')
    top_terms_for_llm: int = 8
    blast_propagation_steps: int = 3
    nvd_api_url: str = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
    exploit_db_rss_url: str = 'https://www.exploit-db.com/rss.xml'
    openrouter_url: str = 'https://openrouter.ai/api/v1/chat/completions'
    vendor_advisory_indexes: Dict[str, str] = field(default_factory=lambda: {
        'Cisco': 'https://sec.cloudapps.cisco.com/security/center/publicationListing.x',
        'Jenkins': 'https://www.jenkins.io/security/advisories/',
        'Nginx': 'https://nginx.org/en/security_advisories.html',
        'Docker': 'https://docs.docker.com/engine/security/',
        'PostgreSQL': 'https://www.postgresql.org/support/security/',
        'Palo Alto': 'https://security.paloaltonetworks.com/',
    })
    local_sources: Dict[str, Path] = field(default_factory=dict)
    exposure_multipliers: Dict[str, float] = field(default_factory=lambda: {
        'internet-facing': 1.4,
        'user-facing': 1.15,
        'internal': 0.9,
        'unknown': 1.0,
    })
    trust_multipliers: Dict[str, float] = field(default_factory=lambda: {
        'root-admin': 1.0,
        'service-account': 0.7,
        'user-session': 0.4,
        'unknown': 0.5,
    })


def load_default_config() -> AnalysisConfig:
    base_dir = Path('/home/iyedpc1/hackathon2026')
    project_dir = base_dir / 'projet'
    return AnalysisConfig(
        base_dir=base_dir,
        local_sources={
            'CVE export': project_dir / 'cve_intel.csv',
            'Yearly threat intel': project_dir / 'historical_intel_yearly.csv',
            'Top 3 threat intel': project_dir / 'historical_intel_top3.csv',
            'CISA KEV snapshot': project_dir / 'cisa_kev.csv',
        },
    )
