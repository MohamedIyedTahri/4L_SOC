playbooks = {

    "sql_injection": {
        "severity": "CRITICAL",
        "priority": "P1",
        "tactic": "Exfiltration",
        "description": "Unauthorized SQL queries targeting database",
        "impact": "Database compromise and data leakage",
        "recommendation": "Sanitize inputs and deploy WAF",
        "actions": [
            "Block source IP immediately",
            "Terminate active database sessions",
            "Rotate database credentials",
            "Audit database logs for data exfiltration",
            "Apply WAF rules"
        ]
    },

    "phishing": {
        "severity": "HIGH",
        "priority": "P2",
        "tactic": "Credential Access",
        "description": "Malicious attempt to steal user credentials",
        "impact": "Account takeover and unauthorized access",
        "recommendation": "Enable MFA and strengthen email filtering",
        "actions": [
            "Block sender domain/email",
            "Alert affected users",
            "Force password reset",
            "Scan attachments and links",
            "Update email filtering rules"
        ]
    },

    "ddos": {
        "severity": "HIGH",
        "priority": "P2",
        "tactic": "Impact",
        "description": "Traffic flooding attack targeting availability",
        "impact": "Service downtime and resource exhaustion",
        "recommendation": "Enable rate limiting and CDN protection",
        "actions": [
            "Enable rate limiting",
            "Block malicious IP ranges",
            "Activate firewall protection",
            "Scale infrastructure",
            "Monitor traffic patterns"
        ]
    },

    "malware": {
        "severity": "CRITICAL",
        "priority": "P1",
        "tactic": "Execution",
        "description": "Malicious software detected in the system",
        "impact": "System compromise and lateral movement",
        "recommendation": "Isolate infected systems and run antivirus",
        "actions": [
            "Isolate infected system",
            "Run full antivirus scan",
            "Remove malicious files",
            "Update system patches",
            "Monitor system behavior"
        ]
    },

    "brute_force": {
        "severity": "HIGH",
        "priority": "P2",
        "tactic": "Credential Access",
        "description": "Multiple failed login attempts detected",
        "impact": "Unauthorized access risk",
        "recommendation": "Enable account lockout and MFA",
        "actions": [
            "Block source IP",
            "Enable account lockout policy",
            "Force password reset",
            "Enable multi-factor authentication",
            "Monitor login activity"
        ]
    },

    "ransomware": {
        "severity": "CRITICAL",
        "priority": "P1",
        "tactic": "Impact",
        "description": "Files encrypted by malicious ransomware",
        "impact": "Data loss and operational disruption",
        "recommendation": "Restore from backups and isolate network",
        "actions": [
            "Isolate infected machines",
            "Disable network shares",
            "Restore from backups",
            "Scan entire network",
            "Apply security patches"
        ]
    },

    "privilege_escalation": {
        "severity": "CRITICAL",
        "priority": "P1",
        "tactic": "Privilege Escalation",
        "description": "Unauthorized elevation of user privileges",
        "impact": "Full system compromise",
        "recommendation": "Review access control and patch vulnerabilities",
        "actions": [
            "Revoke elevated privileges",
            "Audit user permissions",
            "Patch exploited vulnerabilities",
            "Monitor suspicious activities",
            "Reset credentials"
        ]
    },

    "data_exfiltration": {
        "severity": "CRITICAL",
        "priority": "P1",
        "tactic": "Exfiltration",
        "description": "Sensitive data being transferred outside the network",
        "impact": "Data breach and compliance violation",
        "recommendation": "Block data transfer and monitor traffic",
        "actions": [
            "Block suspicious outbound traffic",
            "Audit logs for data access",
            "Encrypt sensitive data",
            "Monitor network traffic",
            "Notify security team"
        ]
    }
}