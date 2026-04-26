from __future__ import annotations

ARCHITECTURE_PROFILE = {
    'Perimeter': [
        {'name': 'Palo Alto', 'version': '10.2.9', 'distribution': 'PA-VM', 'exposure': 'internet-facing', 'trust_level': 'root-admin'},
        {'name': 'Nginx', 'version': '1.24.0', 'distribution': 'nginx mainline', 'exposure': 'internet-facing', 'trust_level': 'service-account'},
        {'name': 'GlobalProtect', 'version': '6.2.4', 'distribution': 'portal+gateway', 'exposure': 'internet-facing', 'trust_level': 'root-admin'},
    ],
    'Backend': [
        {'name': 'Python', 'version': '3.10.14', 'distribution': 'CPython', 'exposure': 'internal', 'trust_level': 'service-account'},
        {'name': 'FastAPI', 'version': '0.110.0', 'distribution': 'uvicorn workers', 'exposure': 'user-facing', 'trust_level': 'service-account'},
        {'name': 'Docker', 'version': '24.0.7', 'distribution': 'docker engine community', 'exposure': 'internal', 'trust_level': 'root-admin'},
        {'name': 'Node', 'version': '20.11.1', 'distribution': 'nodejs lts', 'exposure': 'internal', 'trust_level': 'service-account'},
    ],
    'Database': [
        {'name': 'PostgreSQL', 'version': '15.5', 'distribution': 'community', 'exposure': 'internal', 'trust_level': 'service-account'},
        {'name': 'Redis', 'version': '7.2.4', 'distribution': 'community', 'exposure': 'internal', 'trust_level': 'service-account'},
        {'name': 'SQL', 'version': '2019', 'distribution': 'mssql standard', 'exposure': 'internal', 'trust_level': 'root-admin'},
    ],
    'DevOps': [
        {'name': 'Jenkins', 'version': '2.426.3', 'distribution': 'lts', 'exposure': 'internal', 'trust_level': 'root-admin'},
        {'name': 'GitHub', 'version': 'cloud', 'distribution': 'saas', 'exposure': 'user-facing', 'trust_level': 'user-session'},
        {'name': 'GitLab', 'version': '16.9.1', 'distribution': 'self-managed', 'exposure': 'internal', 'trust_level': 'root-admin'},
    ],
    'Endpoints': [
        {'name': 'Windows', 'version': '11 23H2', 'distribution': 'enterprise', 'exposure': 'user-facing', 'trust_level': 'user-session'},
        {'name': 'Linux', 'version': '22.04', 'distribution': 'ubuntu', 'exposure': 'internal', 'trust_level': 'service-account'},
        {'name': 'Office', 'version': '365', 'distribution': 'microsoft 365 apps', 'exposure': 'user-facing', 'trust_level': 'user-session'},
    ],
}

ENTERPRISE_STACK = {
    zone: [component['name'] for component in components]
    for zone, components in ARCHITECTURE_PROFILE.items()
}

ARCHITECTURE_CATALOG = {
    component['name'].lower(): {'zone': zone, **component}
    for zone, components in ARCHITECTURE_PROFILE.items()
    for component in components
}

ARCHITECTURE_TERMS = sorted(ARCHITECTURE_CATALOG.keys())
ARCHITECTURE_TERMS = [ARCHITECTURE_CATALOG[key]['name'] for key in ARCHITECTURE_TERMS]

ARCHITECTURE_GRAPH = {
    'Internet': ['Palo Alto', 'GlobalProtect', 'Nginx'],
    'Palo Alto': ['GlobalProtect', 'Nginx'],
    'GlobalProtect': ['Nginx', 'FastAPI', 'Jenkins'],
    'Nginx': ['FastAPI', 'Node'],
    'FastAPI': ['PostgreSQL', 'Redis', 'Docker'],
    'Node': ['PostgreSQL', 'Redis'],
    'Docker': ['FastAPI', 'Redis'],
    'Jenkins': ['Docker', 'GitLab'],
    'GitLab': ['PostgreSQL', 'Redis', 'Jenkins'],
    'PostgreSQL': ['FastAPI', 'GitLab'],
    'Redis': ['FastAPI', 'Node'],
    'Windows': ['GitHub', 'Office', 'GlobalProtect'],
    'Linux': ['Docker', 'GitLab', 'Jenkins'],
    'Office': ['Windows', 'GitHub'],
    'GitHub': ['GitLab', 'Jenkins'],
}
