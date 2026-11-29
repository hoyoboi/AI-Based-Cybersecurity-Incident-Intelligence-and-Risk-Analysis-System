"""Explainable, deterministic alert correlation and incident formation."""
from datetime import datetime
from itertools import combinations
from collections import defaultdict

def _date(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))

def _category(alert):
    text = (str(alert.get("alert_type", "")) + " " + str(alert.get("description", ""))).lower()
    if any(k in text for k in ("login", "auth", "password", "credential", "failed")): return "Credential Attack"
    if any(k in text for k in ("scan", "port", "recon", "probe", "enumerat")): return "Network Reconnaissance"
    if any(k in text for k in ("http", "web", "sql", "xss", "request", "url")): return "Suspicious Web Activity"
    if any(k in text for k in ("traffic", "bandwidth", "beacon", "volume", "ddos")): return "Unusual Traffic"
    return "Other"

def correlate_alerts(alerts, time_window_minutes=30, threshold=0.5):
    """Return components containing alert indices and per-alert explanation strings."""
    n = len(alerts); parent = list(range(n)); reasons = defaultdict(set)
    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]; x = parent[x]
        return x
    def union(a,b):
        ra, rb = find(a), find(b)
        if ra != rb: parent[rb] = ra
    for i, j in combinations(range(n), 2):
        a,b=alerts[i],alerts[j]
        try: minutes=abs((_date(a["first_seen"])-_date(b["first_seen"])).total_seconds())/60
        except (ValueError,KeyError,TypeError): continue
        if minutes > time_window_minutes: continue
        points=[]; why=[]
        if a.get("source_ip") not in (None,"","unknown") and a.get("source_ip")==b.get("source_ip"):
            points.append(.40); why.append("same source IP")
        if _category(a)==_category(b) and _category(a)!="Other": points.append(.25); why.append("same alert category")
        if a.get("username") and a.get("username")==b.get("username"): points.append(.20); why.append("same target username")
        if a.get("destination_ip") and a.get("destination_ip")==b.get("destination_ip"): points.append(.15); why.append("same destination IP")
        if a.get("destination_port") and a.get("destination_port")==b.get("destination_port"): points.append(.10); why.append("same destination port")
        if a.get("target") and a.get("target")==b.get("target"): points.append(.10); why.append("same target")
        ev_a=str(a.get("evidence", "")).lower(); ev_b=str(b.get("evidence", "")).lower()
        if ev_a and ev_b and ev_a==ev_b: points.append(.15); why.append("matching evidence")
        score=min(1.0,sum(points))
        if score >= threshold:
            union(i,j)
            reasons[i].update(why); reasons[j].update(why)
    groups=defaultdict(list)
    for i in range(n): groups[find(i)].append(i)
    results=[]
    for inds in groups.values():
        if len(inds)<2:
            explanation={inds[0]: "No related alert met the configured correlation threshold."}
        else:
            explanation={i: "; ".join(sorted(reasons[i])) or "Connected through a correlated alert." for i in inds}
        results.append({"indices":inds,"reasons":explanation,"correlation_strength":round(min(1.0, sum(max(0,len(reasons[i])) for i in inds)/(len(inds)*4)),2)})
    return results
