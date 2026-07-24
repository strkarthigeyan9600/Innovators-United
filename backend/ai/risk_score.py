from ai.isolation_forest import ThreatDetector

detector = ThreatDetector()

def calculate_risk_score(client_ip: str, request_metrics: dict) -> dict:
    """
    Calculate a unified risk score (0-100) based on multiple factors.
    """
    score = 0
    factors = []
    
    # 1. AI Anomaly Detection
    # Extract features from metrics (simulated)
    vector = [
        request_metrics.get("req_rate", 0),
        request_metrics.get("payload_size", 0),
        request_metrics.get("error_rate", 0.0),
        request_metrics.get("unique_ips", 1),
        request_metrics.get("avg_latency", 0.0)
    ]
    
    is_anomaly = detector.analyze_traffic_vector(vector)
    if is_anomaly:
        score += 50
        factors.append("AI Anomaly Detected (Isolation Forest)")
        
    # 2. Heuristics
    if request_metrics.get("req_rate", 0) > 100:
        score += 30
        factors.append("High Request Rate")
        
    if request_metrics.get("error_rate", 0.0) > 0.5:
        score += 20
        factors.append("High Error Rate (Fuzzing/Brute Force Indicator)")
        
    # Cap score at 100
    score = min(100, score)
    
    # Determine Action
    action = "ALLOW"
    if score >= 80:
        action = "BLOCK"
    elif score >= 50:
        action = "CHALLENGE"
        
    return {
        "client_ip": client_ip,
        "risk_score": score,
        "factors": factors,
        "recommended_action": action
    }
