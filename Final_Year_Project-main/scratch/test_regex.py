import re

def detect_payload_anomaly(payload):
    if not payload: return 0.0, "Benign"
    payload = payload.lower()
    
    signatures = [
        (r"(union\s+select|select\s+.*\s+from|admin'|' or '|'or'|' or 1=1|'or 1=1|--|#|/\*)", 0.95, "SQL Injection"),
        (r"(<script|alert\(|onerror|onload|javascript:|eval\(|atob\(|document\.cookie)", 0.90, "XSS Attack"),
        (r"(/etc/passwd|/\.env|/\.git|phpmyadmin|wp-admin|\.\./|/proc/|backup)", 0.85, "Path Traversal")
    ]
    
    for pattern, score, label in signatures:
        if re.search(pattern, payload):
            return score, label
            
    return 0.0, "Benign"

test_payloads = [
    "Username: admin | Password: ' OR '1'='1",
    "admin'",
    "select * from users",
    "' or 1=1 --",
    "benign request"
]

for p in test_payloads:
    score, label = detect_payload_anomaly(p)
    print(f"Payload: [{p}] -> {label} ({score})")
