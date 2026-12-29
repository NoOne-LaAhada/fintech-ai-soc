import os, json, time, math
from typing import Dict, Any, Optional
import pandas as pd
import requests
from fastapi import FastAPI

AI_ENGINE_URL = os.environ.get("AI_ENGINE_URL", "http://ai-engine:8000/predict")
SIEM_URL = os.environ.get("SIEM_URL", "http://siem-lite:8000/alerts")
SOAR_URL = os.environ.get("SOAR_URL", "http://soar:8000/respond")
ARTIFACTS_DIR = os.environ.get("ARTIFACTS_DIR", "/app/artifacts")

app = FastAPI(title="Fintech Layer 2 - Ingestion & Preprocessing", version="1.0.0")

def load_features():
    with open(os.path.join(ARTIFACTS_DIR, "feature_list.json")) as f:
        return json.load(f)

def safe_float(v):
    try:
        if v is None:
            return 0.0
        fv = float(v)
        return fv if math.isfinite(fv) else 0.0
    except Exception:
        return 0.0

def forward_flow(features: Dict[str, float], source: Dict[str, Any], attack_start_ts: Optional[float] = None):
    payload = {"features": features, "source": source}
    r_ai_raw = requests.post(AI_ENGINE_URL, json=payload, timeout=15)
    if r_ai_raw.status_code >= 400:
        raise RuntimeError(f"AI Engine error {r_ai_raw.status_code}: {r_ai_raw.text}")
    r_ai = r_ai_raw.json()

    r_siem_raw = requests.post(SIEM_URL, json={"alert": r_ai, "attack_start_ts": attack_start_ts}, timeout=5)
    if r_siem_raw.status_code >= 400:
        raise RuntimeError(f"SIEM error {r_siem_raw.status_code}: {r_siem_raw.text}")
    r_siem = r_siem_raw.json()

    r_soar_raw = requests.post(SOAR_URL, json={"alert": r_ai}, timeout=5)
    r_soar = r_soar_raw.json() if r_soar_raw.status_code < 400 else {"error": r_soar_raw.text}

    return {"alert": r_ai, "siem": r_siem, "soar": r_soar}

@app.get("/health")
def health():
    return {"status": "ok", "component": "ingestor"}

@app.post("/ingest")
def ingest_event(body: Dict[str, Any]):
    features = body.get("features", {})
    source = body.get("source", {})
    attack_start_ts = body.get("attack_start_ts", time.time())
    return forward_flow(features, source, attack_start_ts)

@app.post("/replay")
def replay_csv(limit: int = 6):
    df = pd.read_csv(os.path.join(ARTIFACTS_DIR, "test_predictions_sample.csv"))
    fnames = load_features()
    results = []
    for idx, row in df.head(limit).iterrows():
        feats = {f: safe_float(row.get(f, 0.0)) for f in fnames}
        true_lbl = int(row.get("true_label", 0))
        source = {
            "sensor": "pcaps-replay",
            "src_ip": f"192.168.56.{200+idx}",
            "src_port": 50000+idx,
            "dst_ip": "172.28.0.10",
            "dst_port": 22 if true_lbl == 1 else 443,
            "protocol": "TCP",
            "signature": "ssh-bruteforce" if true_lbl == 1 else "http"
        }
        results.append({
            "row": idx,
            "true_label": true_lbl,
            **forward_flow(feats, source, attack_start_ts=time.time() - 0.05)
        })
    return {"replayed": len(results), "results": results}
