"""Local, defensive SOC training dashboard. No network probing or capture."""
from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
import os, sqlite3, hashlib, json
from typing import Literal
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

class Event(BaseModel):
    timestamp: datetime
    src_ip: str
    dst_ip: str
    dst_port: int = Field(ge=1, le=65535)
    protocol: Literal["TCP", "UDP"]
    action: Literal["ALLOW", "DENY", "LOGIN_FAILURE"]

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def valid_ip(cls, value):
        return str(ip_address(value))

    @field_validator("timestamp")
    @classmethod
    def utc(cls, value):
        if value.tzinfo is None:
            raise ValueError("Timezone is required")
        return value.astimezone(timezone.utc)

class Batch(BaseModel):
    events: list[Event] = Field(min_length=1, max_length=5000)

class Review(BaseModel):
    reviewed: bool

def detect(events):
    """Crossing-based rolling 60-second rule, per source and event type."""
    queues = defaultdict(deque)
    alerts = []
    for e in sorted(events, key=lambda x: x.timestamp):
        if e.action == "ALLOW":
            continue
        rule, threshold, severity = (
            ("Repeated login failures", 5, "high") if e.action == "LOGIN_FAILURE"
            else ("Denied connection burst", 10, "medium")
        )
        key = (e.src_ip, e.action)
        q = queues[key]
        while q and (e.timestamp - q[0]).total_seconds() > 60:
            q.popleft()
        q.append(e.timestamp)
        if len(q) == threshold:
            alert_id = hashlib.sha256(f"{rule}|{e.src_ip}|{e.timestamp.isoformat()}".encode()).hexdigest()[:24]
            alerts.append(dict(id=alert_id, rule=rule, severity=severity, source=e.src_ip,
                               timestamp=e.timestamp.isoformat(), count=threshold))
    return alerts

def create_app(db_path=None):
    db_path = str(db_path or os.environ.get("SOC_DB", "soc.sqlite3"))
    app = FastAPI(title="Network Security Monitoring Dashboard")

    @contextmanager
    def connection():
        conn = sqlite3.connect(db_path)
        try:
            with conn:
                conn.execute("CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
                conn.execute("CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY, reviewed INTEGER NOT NULL)")
                yield conn
        finally:
            conn.close()

    def load(conn):
        return [Event.model_validate_json(r[0]) for r in conn.execute("SELECT payload FROM events")]

    def insert(events):
        with connection() as conn:
            before = conn.total_changes
            for event in events:
                payload = event.model_dump_json()
                event_id = hashlib.sha256(payload.encode()).hexdigest()
                conn.execute("INSERT OR IGNORE INTO events VALUES (?, ?)", (event_id, payload))
            added = conn.total_changes - before
            if conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] > 20000:
                raise HTTPException(409, "Local lab limit of 20,000 unique events exceeded")
        return {"inserted": added}

    @app.post("/api/events")
    def ingest(batch: Batch):
        return insert(batch.events)

    @app.post("/api/demo")
    def demo():
        path = Path(__file__).with_name("sample.json")
        return insert(Batch.model_validate_json(path.read_text()).events)

    @app.get("/api/dashboard")
    def dashboard():
        with connection() as conn:
            events = sorted(load(conn), key=lambda e: e.timestamp, reverse=True)
            reviews = dict(conn.execute("SELECT id, reviewed FROM reviews"))
        alerts = sorted(detect(events), key=lambda a: a["timestamp"], reverse=True)
        for alert in alerts:
            alert["reviewed"] = bool(reviews.get(alert["id"]))
        timeline = defaultdict(lambda: {"allow": 0, "deny": 0, "login_failure": 0})
        for event in events:
            bucket = event.timestamp.replace(second=0, microsecond=0).isoformat()
            timeline[bucket][event.action.lower()] += 1
        return {
            "total": len(events),
            "denied": sum(e.action == "DENY" for e in events),
            "login_failures": sum(e.action == "LOGIN_FAILURE" for e in events),
            "open_alerts": sum(not a["reviewed"] for a in alerts),
            "alerts": alerts,
            "timeline": [{"minute": k, **timeline[k]} for k in sorted(timeline)[-60:]],
            "events": [e.model_dump(mode="json") for e in events[:200]],
        }

    @app.patch("/api/alerts/{alert_id}")
    def review(alert_id: str, data: Review):
        with connection() as conn:
            if alert_id not in {a["id"] for a in detect(load(conn))}:
                raise HTTPException(404, "Unknown alert")
            conn.execute("INSERT INTO reviews VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET reviewed=excluded.reviewed",
                         (alert_id, int(data.reviewed)))
        return {"reviewed": data.reviewed}

    dist = Path(__file__).resolve().parents[1] / "frontend" / "dist"
    if dist.exists():
        app.mount("/", StaticFiles(directory=dist, html=True), name="frontend")
    return app

app = create_app()
