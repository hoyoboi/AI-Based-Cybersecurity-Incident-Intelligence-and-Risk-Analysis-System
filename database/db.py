"""Small SQLite persistence layer for alerts, incidents, and their links."""
import json
import sqlite3
from pathlib import Path

def connect(db_path):
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn=sqlite3.connect(str(db_path), timeout=20)
    conn.row_factory=sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def initialize_database(db_path):
    with connect(db_path) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS alerts (
          alert_id TEXT PRIMARY KEY, alert_type TEXT, severity TEXT, source_ip TEXT,
          description TEXT, detection_method TEXT, confidence REAL, first_seen TEXT,
          last_seen TEXT, related_event_ids TEXT, evidence TEXT, status TEXT,
          username TEXT, destination_port INTEGER, destination_ip TEXT, target TEXT,
          raw_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS incidents (
          incident_id TEXT PRIMARY KEY, category TEXT NOT NULL, ml_category TEXT,
          model_confidence REAL, risk_score INTEGER NOT NULL, risk_level TEXT NOT NULL,
          status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          explanation TEXT NOT NULL, risk_reasons TEXT NOT NULL,
          recommendations TEXT NOT NULL, correlation_strength REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS incident_alerts (
          incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
          alert_id TEXT NOT NULL REFERENCES alerts(alert_id),
          correlation_reason TEXT NOT NULL, PRIMARY KEY(incident_id, alert_id)
        );
        """)

def save_alert(db_path, alert):
    columns=["alert_id","alert_type","severity","source_ip","description","detection_method","confidence","first_seen","last_seen","related_event_ids","evidence","status","username","destination_port","destination_ip","target"]
    vals=[json.dumps(alert[k]) if k in ("related_event_ids","evidence") else alert.get(k) for k in columns]
    vals.append(json.dumps(alert,default=str))
    with connect(db_path) as c:
        cur=c.execute(f"INSERT OR IGNORE INTO alerts ({','.join(columns)},raw_json) VALUES ({','.join('?' for _ in range(len(columns)+1))})", vals)
        return cur.rowcount == 1

def save_incident(db_path, incident, alerts):
    # Ensure parent alert rows exist before opening the incident transaction.
    for alert in alerts:
        save_alert(db_path, alert)
    with connect(db_path) as c:
        c.execute("""INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(incident_id) DO UPDATE SET category=excluded.category,ml_category=excluded.ml_category,model_confidence=excluded.model_confidence,risk_score=excluded.risk_score,risk_level=excluded.risk_level,updated_at=excluded.updated_at,explanation=excluded.explanation,risk_reasons=excluded.risk_reasons,recommendations=excluded.recommendations,correlation_strength=excluded.correlation_strength""",
        (incident["incident_id"],incident["category"],incident.get("ml_category"),incident.get("model_confidence"),incident["risk_score"],incident["risk_level"],incident.get("status","open"),incident["created_at"],incident["updated_at"],incident["explanation"],json.dumps(incident["risk_reasons"]),json.dumps(incident["recommendations"]),incident["correlation_strength"]))
        for alert, reason in zip(alerts, incident["alert_reasons"]):
            c.execute("INSERT OR IGNORE INTO incident_alerts VALUES (?,?,?)",(incident["incident_id"],alert["alert_id"],reason))

def list_incidents(db_path):
    with connect(db_path) as c:
        rows=c.execute("SELECT i.*,COUNT(ia.alert_id) alert_count FROM incidents i LEFT JOIN incident_alerts ia USING(incident_id) GROUP BY i.incident_id ORDER BY CASE i.risk_level WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END DESC,i.updated_at DESC").fetchall()
        return [dict(r) for r in rows]

def get_incident(db_path, incident_id):
    with connect(db_path) as c:
        row=c.execute("SELECT * FROM incidents WHERE incident_id=?",(incident_id,)).fetchone()
        if not row: return None
        incident=dict(row)
        incident["risk_reasons"]=json.loads(incident["risk_reasons"]); incident["recommendations"]=json.loads(incident["recommendations"])
        alerts=[]
        for a in c.execute("SELECT a.*,ia.correlation_reason FROM alerts a JOIN incident_alerts ia USING(alert_id) WHERE ia.incident_id=? ORDER BY a.first_seen",(incident_id,)):
            item=dict(a); item["related_event_ids"]=json.loads(item["related_event_ids"] or "[]"); item["evidence"]=json.loads(item["evidence"] or "{}"); alerts.append(item)
        incident["alerts"]=alerts
        return incident

def update_status(db_path, incident_id, status):
    allowed={"open","investigating","resolved","closed"}
    if status not in allowed: raise ValueError("Unsupported incident status")
    from datetime import datetime,timezone
    with connect(db_path) as c:
        cur=c.execute("UPDATE incidents SET status=?,updated_at=? WHERE incident_id=?",(status,datetime.now(timezone.utc).isoformat(),incident_id))
        return cur.rowcount > 0

def count_alerts(db_path):
    with connect(db_path) as c: return c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
