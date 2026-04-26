from core.playbook import playbooks

def calculate_priority(severity):
    mapping = {
        "CRITICAL": 100,
        "HIGH": 80,
        "MEDIUM": 60,
        "LOW": 40
    }
    return mapping.get(severity, 50)

def get_risk_level(score):
    if score >= 90:
        return "CRITICAL"
    elif score >= 70:
        return "HIGH"
    else:
        return "MEDIUM"

def generate_response(threat):
    data = playbooks.get(threat)

    if not data:
        return {"error": "Unknown threat"}

    score = calculate_priority(data["severity"])

    return {
        "threat": threat,
        "severity": data["severity"],
        "priority_score": score,
        "risk_level": get_risk_level(score),
        "tactic": data["tactic"],
        "description": data["description"],
        "impact": data["impact"],
        "recommendation": data["recommendation"],
        "response_plan": data["actions"]
    }