def detect_payload_anomaly(payload):
    if not payload: return 0.0, "Benign"
    payload = payload.lower()
    print(f"Payload: [{payload}]")
    
    signatures = [
        (["union", "select*", "from*", "admin'", "1=1", "'or", "sleep(", "benchmark("], 0.95, "SQL Injection"),
    ]
    
    for patterns, score, label in signatures:
        for p in patterns:
            print(f"  Checking pattern: [{p}] in payload? {p in payload}")
            if p in payload:
                return score, label
            
    return 0.0, "Benign"

test_payload = "Username: admin | Password: ' OR '1'='1"
detect_payload_anomaly(test_payload)
