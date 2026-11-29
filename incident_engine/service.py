"""Connect alert ingestion, correlation, classification, risk, and storage."""
import hashlib
import json
from datetime import datetime, timezone
from database import db
from incident_engine.correlation import correlate_alerts
from incident_engine.risk_engine import calculate_risk
from incident_engine.recommendation_engine import generate_recommendations
from ml.model import predict_incident
from utils.config import DB_PATH, TIME_WINDOW_MINUTES, CORRELATION_THRESHOLD

def _category(alerts):
    from incident_engine.correlation import _category as category_for
    counts={}
    for alert in alerts:
        category=category_for(alert); counts[category]=counts.get(category,0)+1
    return max(counts,key=counts.get) if counts else "Other"

def _features(alerts):
    from incident_engine.risk_engine import SEV
    import pandas as pd
    dates=[datetime.fromisoformat(a["first_seen"].replace("Z","+00:00")) for a in alerts]
    return {"number_of_alerts":len(alerts),"failed_login_count":sum("login" in (a["alert_type"]+" "+a["description"]).lower() or "auth" in a["alert_type"].lower() for a in alerts),
      "unique_source_ips":len({a["source_ip"] for a in alerts if a["source_ip"]!="unknown"}),
      "unique_usernames":len({a["username"] for a in alerts if a.get("username")}),
      "unique_destination_ports":len({a["destination_port"] for a in alerts if a.get("destination_port")}),
      "average_severity":sum(SEV.get(a["severity"],45) for a in alerts)/len(alerts)/20,
      "time_window":max(1,(max(dates)-min(dates)).total_seconds()/60) if len(dates)>1 else 1,
      "alert_category_counts":len(alerts)}

def import_alerts(alerts, db_path=DB_PATH, time_window_minutes=TIME_WINDOW_MINUTES, threshold=CORRELATION_THRESHOLD):
    db.initialize_database(db_path)
    inserted=[a for a in alerts if db.save_alert(db_path,a)]
    if not inserted: return {"received":len(alerts),"imported":0,"duplicates":len(alerts),"incidents_created":0,"errors":[]}
    # Existing alerts are included, so later uploads can join an existing incident.
    with db.connect(db_path) as c:
        rows=c.execute("SELECT raw_json FROM alerts").fetchall()
        all_alerts=[json.loads(r["raw_json"]) for r in rows]
        membership={r["alert_id"]:r["incident_id"] for r in c.execute("SELECT alert_id,incident_id FROM incident_alerts")}
    groups=correlate_alerts(all_alerts,time_window_minutes,threshold)
    now=datetime.now(timezone.utc).isoformat(); created=0
    for group in groups:
        members=[all_alerts[i] for i in group["indices"]]
        member_ids={a["alert_id"] for a in members}
        if not member_ids.intersection(a["alert_id"] for a in inserted): continue
        existing_ids={membership[x] for x in member_ids if x in membership}
        if existing_ids:
            incident_id=sorted(existing_ids)[0]
            # Avoid silently merging two previously managed incidents.
            if len(existing_ids)>1: continue
            previous=db.get_incident(db_path,incident_id)
            if previous:
                known={a["alert_id"] for a in previous["alerts"]}
                members=[a for a in members if a["alert_id"] in known or a["alert_id"] in member_ids]
                created-=0
        else:
            seed="|".join(sorted(member_ids))
            incident_id="INC-"+hashlib.sha256(seed.encode()).hexdigest()[:10].upper()
            previous=db.get_incident(db_path,incident_id)
        category=_category(members)
        ml_category,confidence=predict_incident(_features(members))
        risk=calculate_risk(members,group["correlation_strength"])
        explanations=[]
        for alert in members:
            reason=group["reasons"].get(all_alerts.index(alert),"No correlation match")
            explanations.append(f"{alert['alert_id']}: {reason}")
        incident={"incident_id":incident_id,"category":category,"ml_category":ml_category,"model_confidence":confidence,
          "risk_score":risk["score"],"risk_level":risk["level"],"status":previous["status"] if previous else "open",
          "created_at":previous["created_at"] if previous else now,"updated_at":now,
          "explanation":"Related alerts were grouped using source, category, target, evidence, and time-window signals. "+(" ".join(explanations)),
          "risk_reasons":risk["reasons"],"recommendations":generate_recommendations(category,risk["level"]),
          "correlation_strength":group["correlation_strength"],"alert_reasons":[group["reasons"].get(all_alerts.index(a),"Correlated through incident group") for a in members]}
        db.save_incident(db_path,incident,members)
        if not previous: created+=1
    return {"received":len(alerts),"imported":len(inserted),"duplicates":len(alerts)-len(inserted),"incidents_created":created,"errors":[]}
