
from core.ai_analyst import analyze_scan

scan = {
    "target": "https://pmsecurity.online",
    "http_status": 200,
    "server": "GitHub.com",
    "findings": [
        {
            "name": "Missing Content-Security-Policy",
            "severity": "Medium",
            "confidence": "High",
            "evidence": "Header not present"
        },
        {
            "name": "Missing Strict-Transport-Security",
            "severity": "Medium",
            "confidence": "High",
            "evidence": "Header not present"
        }
    ]
}

try:
    result = analyze_scan(scan)
    print("\nVULNEX AI ANALYSIS\n")
    print(result)
except Exception as error:
    print("AI analysis failed:", error)

