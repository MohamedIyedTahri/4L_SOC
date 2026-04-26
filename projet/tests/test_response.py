from core.response_engine import generate_response

tests = [
    "sql_injection",
    "phishing",
    "ddos",
    "malware",
    "brute_force",
    "ransomware",
    "privilege_escalation",
    "data_exfiltration",
    "unknown_attack"  # test erreur
]

for t in tests:
    print("\n====================")
    print("Testing:", t)
    print(generate_response(t))