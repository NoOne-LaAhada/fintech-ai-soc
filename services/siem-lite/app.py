import os, sqlite3, json
from datetime import datetime, timezone
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from typing import Dict, Any, Optional

DB_PATH = "/app/data/siem.db"
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        alert_id TEXT PRIMARY KEY,
        timestamp TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        dst_port INTEGER,
        signature TEXT,
        label TEXT,
        threat_score REAL,
        action TEXT,
        mitre_id TEXT,
        mitre_name TEXT,
        tactic TEXT,
        requires_hitl INTEGER,
        xai_json TEXT,
        attack_start_ts REAL,
        mttd_ms REAL,
        response_ts REAL,
        mttr_ms REAL,
        raw_json TEXT
    )
    """)
    conn.commit()
    conn.close()

init_db()
app = FastAPI(title="SIEM-Lite & Correlation", version="1.0.0")

class AlertIn(BaseModel):
    alert: Dict[str, Any]
    attack_start_ts: Optional[float] = None

@app.get("/health")
def health():
    return {"status": "ok", "component": "siem-lite"}

@app.post("/alerts")
def ingest_alert(payload: AlertIn):
    a = payload.alert
    pred = a.get("prediction", {})
    src = a.get("source", {})
    mitre = a.get("mitre_attack", {})
    resp = a.get("response", {})
    alert_ts_str = a.get("timestamp")
    alert_epoch = datetime.fromisoformat(alert_ts_str.replace("Z", "+00:00")).timestamp() if alert_ts_str else datetime.now(timezone.utc).timestamp()
    mttd_ms = (alert_epoch - payload.attack_start_ts) * 1000.0 if payload.attack_start_ts else None

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        INSERT OR REPLACE INTO alerts (
            alert_id, timestamp, src_ip, dst_ip, dst_port, signature,
            label, threat_score, action, mitre_id, mitre_name, tactic,
            requires_hitl, xai_json, attack_start_ts, mttd_ms,
            response_ts, mttr_ms, raw_json
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (
        a.get("alert_id"),
        alert_ts_str,
        src.get("src_ip"),
        src.get("dst_ip"),
        src.get("dst_port"),
        src.get("signature"),
        pred.get("label"),
        pred.get("threat_score"),
        resp.get("action"),
        mitre.get("technique_id"),
        mitre.get("technique_name"),
        mitre.get("tactic"),
        1 if resp.get("requires_hitl") else 0,
        json.dumps(a.get("xai", {})),
        payload.attack_start_ts,
        mttd_ms,
        None,
        None,
        json.dumps(a)
    ))
    conn.commit()
    conn.close()
    return {"status": "indexed", "alert_id": a.get("alert_id"), "mttd_ms": mttd_ms}

@app.post("/alerts/{alert_id}/response_ts")
def update_response(alert_id: str, body: Dict[str, Any]):
    resp_ts = body.get("response_ts")
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT timestamp FROM alerts WHERE alert_id=?", (alert_id,))
    row = c.fetchone()
    mttr_ms = None
    if row and row[0] and resp_ts:
        alert_epoch = datetime.fromisoformat(row[0].replace("Z", "+00:00")).timestamp()
        mttr_ms = (resp_ts - alert_epoch) * 1000.0
    c.execute("UPDATE alerts SET response_ts=?, mttr_ms=? WHERE alert_id=?", (resp_ts, mttr_ms, alert_id))
    conn.commit()
    conn.close()
    return {"alert_id": alert_id, "mttr_ms": mttr_ms}

@app.get("/alerts")
def list_alerts(limit: int = 50):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return {"count": len(rows), "alerts": rows}

@app.get("/stats")
def stats():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT COUNT(*), AVG(mttd_ms), AVG(mttr_ms), SUM(CASE WHEN threat_score>=0.8 THEN 1 ELSE 0 END) FROM alerts")
    total, avg_mttd, avg_mttr, high_cnt = c.fetchone()
    conn.close()
    return {
        "total_alerts": total or 0,
        "high_severity_alerts": high_cnt or 0,
        "avg_mttd_ms": round(avg_mttd, 2) if avg_mttd else None,
        "avg_mttr_ms": round(avg_mttr, 2) if avg_mttr else None
    }

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT alert_id, timestamp, src_ip, dst_port, label, threat_score, action, mitre_id, mttd_ms, mttr_ms FROM alerts ORDER BY timestamp DESC LIMIT 100")
    rows = c.fetchall()
    conn.close()
    trs = "".join(
        f"<tr><td>{r['alert_id']}</td><td>{r['timestamp']}</td><td>{r['src_ip']}</td><td>{r['dst_port']}</td>"
        f"<td>{r['label']}</td><td>{r['threat_score']}</td><td>{r['action']}</td><td>{r['mitre_id']}</td>"
        f"<td>{r['mttd_ms']}</td><td>{r['mttr_ms']}</td></tr>" for r in rows
    )
    return f"""
    <html><head><title>Fintech AI-SOC - SIEM-Lite Dashboard</title>
    <style>body{{font-family:Arial;margin:20px}} table{{border-collapse:collapse;width:100%}}
    th,td{{border:1px solid #ccc;padding:6px;font-size:12px}} th{{background:#1e3a5f;color:white}}</style></head>
    <body><h2>Fintech AI-SOC - SIEM-Lite Alert Dashboard</h2>
    <table><tr><th>Alert ID</th><th>Timestamp</th><th>Src IP</th><th>Port</th><th>Label</th><th>Score</th>
    <th>Action</th><th>MITRE</th><th>MTTD(ms)</th><th>MTTR(ms)</th></tr>{trs}</table></body></html>
    """
