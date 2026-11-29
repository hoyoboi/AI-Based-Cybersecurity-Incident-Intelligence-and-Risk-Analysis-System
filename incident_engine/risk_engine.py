"""Project-defined transparent risk score (not an industry standard)."""
SEV={"info":5,"low":20,"medium":45,"high":75,"critical":100}
def calculate_risk(alerts, correlation_strength=0.0):
    n=max(1,len(alerts)); avg=sum(SEV.get(str(a.get("severity","medium")).lower(),45) for a in alerts)/n
    severity_points=round(avg*.40); volume_points=min(25,round((n-1)*2.5))
    times=[a.get("first_seen") for a in alerts if a.get("first_seen")]
    try:
        from datetime import datetime
        dates=[datetime.fromisoformat(t.replace("Z","+00:00")) for t in times]
        mins=max(0,(max(dates)-min(dates)).total_seconds()/60) if len(dates)>1 else 0
    except Exception: mins=0
    frequency_points=min(15,round(n*5/(1+mins/10)))
    target_count=len({a.get("username") or a.get("target") for a in alerts if a.get("username") or a.get("target")})
    target_points=min(10,target_count*2)
    correlation_points=round(max(0,min(1,correlation_strength))*10)
    score=min(100,severity_points+volume_points+frequency_points+target_points+correlation_points)
    level="LOW" if score<=30 else "MEDIUM" if score<=60 else "HIGH" if score<=80 else "CRITICAL"
    reasons=[f"Severity contributes {severity_points}/40 (average normalized severity {avg:.1f}/100).",f"Alert volume contributes {volume_points}/25 across {len(alerts)} alert(s).",f"Event frequency contributes {frequency_points}/15 over {mins:.1f} minute(s).",f"Affected targets contribute {target_points}/10 ({target_count} distinct target(s)).",f"Correlation strength contributes {correlation_points}/10 (configured correlation evidence)."]
    return {"score":score,"level":level,"reasons":reasons,"components":{"severity":severity_points,"volume":volume_points,"frequency":frequency_points,"targets":target_points,"correlation":correlation_points}}
