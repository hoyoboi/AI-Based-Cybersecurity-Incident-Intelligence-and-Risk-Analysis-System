"""Alert normalization for CSV/JSON input and Project 1 field mapping."""
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

FIELD_ALIASES = {
    "alert_id": ["alert_id", "id", "event_id"],
    "alert_type": ["alert_type", "event_type", "type", "category", "rule_name"],
    "severity": ["severity", "level", "priority"],
    "source_ip": ["source_ip", "src_ip", "src", "ip", "client_ip"],
    "description": ["description", "message", "details", "reason"],
    "detection_method": ["detection_method", "detector", "method", "rule"],
    "confidence": ["confidence", "score"],
    "first_seen": ["first_seen", "timestamp", "time", "created_at", "@timestamp"],
    "last_seen": ["last_seen", "timestamp", "time", "created_at", "@timestamp"],
    "related_event_ids": ["related_event_ids", "event_ids"],
    "evidence": ["evidence", "raw_data", "context", "request_info"],
    "status": ["status", "state"],
    "username": ["username", "user", "target_user", "account", "user_id"],
    "destination_port": ["destination_port", "dst_port", "dest_port", "port"],
    "destination_ip": ["destination_ip", "dst_ip", "dest_ip"],
    "target": ["target", "hostname", "host", "url", "target_host"],
}

def _timestamp(value: Any) -> str:
    if value is None or str(value).strip() == "":
        raise ValueError("first_seen timestamp is required")
    text = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"invalid timestamp: {value}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()

def normalize_alert(raw: dict, field_mapping: dict | None = None) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("record must be a JSON object")
    mapping = field_mapping or {}
    normalized = {}
    lower = {str(k).lower(): v for k, v in raw.items()}
    for field, aliases in FIELD_ALIASES.items():
        selected = mapping.get(field)
        candidates = [selected] if selected else aliases
        val = next((lower.get(str(key).lower()) for key in candidates if key and lower.get(str(key).lower()) is not None), None)
        normalized[field] = val
    normalized["alert_type"] = str(normalized["alert_type"] or "Unknown").strip()
    normalized["severity"] = str(normalized["severity"] or "medium").strip().lower()
    severity_map = {"informational": "info", "information": "info", "warning": "medium", "moderate": "medium", "minor": "low", "major": "high", "urgent": "critical"}
    normalized["severity"] = severity_map.get(normalized["severity"], normalized["severity"])
    if normalized["severity"] not in {"info", "low", "medium", "high", "critical"}:
        normalized["severity"] = "medium"
    normalized["source_ip"] = str(normalized["source_ip"] or "unknown").strip()
    normalized["description"] = str(normalized["description"] or "").strip()
    if not normalized["description"] and lower.get("login_status"):
        normalized["description"] = f"Project 1 login status: {lower['login_status']}"
    normalized["detection_method"] = str(normalized["detection_method"] or "unspecified").strip()
    try:
        normalized["confidence"] = float(normalized["confidence"]) if normalized["confidence"] not in (None, "") else None
    except (TypeError, ValueError):
        normalized["confidence"] = None
    if normalized["confidence"] is not None and not 0 <= normalized["confidence"] <= 1:
        normalized["confidence"] = min(1.0, max(0.0, normalized["confidence"] / 100 if normalized["confidence"] > 1 else normalized["confidence"]))
    normalized["first_seen"] = _timestamp(normalized["first_seen"])
    normalized["last_seen"] = _timestamp(normalized["last_seen"] or normalized["first_seen"])
    for field in ("related_event_ids", "evidence"):
        value = normalized[field]
        if isinstance(value, str):
            try: value = json.loads(value)
            except (json.JSONDecodeError, TypeError): pass
        normalized[field] = value if value is not None else ([] if field == "related_event_ids" else {})
    normalized["status"] = str(normalized["status"] or "new").strip().lower()
    for field in ("username", "destination_port", "destination_ip", "target"):
        normalized[field] = str(normalized[field]).strip() if normalized[field] not in (None, "") else None
    if normalized["destination_port"]:
        try: normalized["destination_port"] = int(float(normalized["destination_port"]))
        except ValueError: normalized["destination_port"] = None
    canonical = {k: normalized.get(k) for k in ("alert_type", "severity", "source_ip", "first_seen", "description", "username", "destination_port")}
    if not normalized["alert_id"]:
        normalized["alert_id"] = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest()[:20]
    normalized["alert_id"] = str(normalized["alert_id"]).strip()
    return normalized
