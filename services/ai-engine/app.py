import os
import json
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import List, Dict

import numpy as np
import pandas as pd
import xgboost as xgb
import shap
from fastapi import FastAPI, HTTPException

from schemas import FEATURE_NAMES, PredictRequest, AlertResponse

ARTIFACTS_DIR = os.environ.get("ARTIFACTS_DIR", "/app/artifacts")
MODEL_PATH = os.path.join(ARTIFACTS_DIR, "xgb_ids_model.json")
FEATURES_PATH = os.path.join(ARTIFACTS_DIR, "feature_list.json")
THRESHOLD_PATH = os.path.join(ARTIFACTS_DIR, "threshold_config.json")

model = None
explainer = None
feature_names: List[str] = []
threshold_cfg: Dict = {}
model_version = "xgb-fintech-ids-v1.0"

@asynccontextmanager
async def lifespan(app: FastAPI):
    global model, explainer, feature_names, threshold_cfg

    with open(FEATURES_PATH, "r", encoding="utf-8-sig") as f:
        feature_names = json.load(f)
    if feature_names != FEATURE_NAMES:
        raise RuntimeError("feature_list.json tidak sama dengan kontrak FEATURE_NAMES di schemas.py")

    with open(THRESHOLD_PATH, "r", encoding="utf-8-sig") as f:
        threshold_cfg = json.load(f)

    clf = xgb.XGBClassifier()
    clf._estimator_type = "classifier"
    clf.load_model(MODEL_PATH)
    booster_features = clf.get_booster().feature_names
    if list(booster_features) != feature_names:
        raise RuntimeError("Urutan fitur model tidak cocok dengan feature_list.json")

    model = clf
    explainer = shap.TreeExplainer(model)
    yield

app = FastAPI(
    title="Fintech AI-SOC - Layer 3 AI Inference Engine (Tuned v2)",
    version="2.0.0",
    lifespan=lifespan
)

def map_mitre(source, is_anomaly: bool) -> dict:
    if not is_anomaly:
        return {
            "technique_id": "N/A",
            "technique_name": "None (Benign)",
            "tactic": "None"
        }
    sig = (source.signature or "").lower()
    if "ssh" in sig or "brute" in sig or source.dst_port == 22:
        return {
            "technique_id": "T1110.001",
            "technique_name": "Brute Force: Password Guessing",
            "tactic": "Credential Access"
        }
    if "scan" in sig or "nmap" in sig:
        return {
            "technique_id": "T1046",
            "technique_name": "Network Service Discovery",
            "tactic": "Discovery"
        }
    if "sql" in sig or source.dst_port in (80, 443, 8080):
        return {
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "tactic": "Initial Access"
        }
    return {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery"
    }

def determine_response(score: float, src_ip: str, source) -> dict:
    low = float(threshold_cfg.get("low", 0.5))
    high = float(threshold_cfg.get("high", 0.8))
    susp_low = float(threshold_cfg.get("suspicious_low_threshold", 0.0001))
    susp_kw = [k.lower() for k in threshold_cfg.get("suspicious_keywords", ["slow", "scan", "brute", "nmap"])]
    whitelist = set(threshold_cfg.get("whitelist", []))

    if src_ip in whitelist:
        return {
            "policy": "graduated_v2_context_aware",
            "action": "ALLOW_WHITELISTED",
            "whitelist_hit": True,
            "requires_hitl": False
        }
    if score >= high:
        return {
            "policy": "graduated_v2_context_aware",
            "action": "BLOCK_IP_PENDING",
            "whitelist_hit": False,
            "requires_hitl": False
        }
    if score >= low:
        return {
            "policy": "graduated_v2_context_aware",
            "action": "ESCALATE_HITL",
            "whitelist_hit": False,
            "requires_hitl": True
        }
    sig = (source.signature or "").lower()
    if any(k in sig for k in susp_kw) and score >= susp_low:
        return {
            "policy": "graduated_v2_context_aware",
            "action": "ESCALATE_HITL",
            "whitelist_hit": False,
            "requires_hitl": True
        }
    return {
        "policy": "graduated_v2_context_aware",
        "action": "LOG_ONLY",
        "whitelist_hit": False,
        "requires_hitl": False
    }

@app.get("/health")
def health():
    return {
        "status": "ok",
        "model_version": model_version,
        "policy_version": "graduated_v2_context_aware",
        "n_features": len(feature_names)
    }

@app.post("/predict", response_model=AlertResponse)
def predict(req: PredictRequest):
    if model is None:
        raise HTTPException(status_code=503, detail="Model belum siap")

    t0 = time.perf_counter()
    row = []
    for fname in feature_names:
        val = req.features.get(fname, 0.0)
        try:
            val = float(val)
            if not np.isfinite(val):
                val = 0.0
        except Exception:
            val = 0.0
        row.append(val)

    X = pd.DataFrame([row], columns=feature_names, dtype=np.float32)
    prob = float(model.predict_proba(X)[0][1])

    try:
        sv = explainer.shap_values(X, check_additivity=False)
        if isinstance(sv, list):
            sv_arr = np.array(sv[1])[0]
        else:
            sv_arr = np.array(sv)
            if sv_arr.ndim == 3:
                sv_arr = sv_arr[0, :, 1]
            elif sv_arr.ndim == 2 and sv_arr.shape[0] == 1:
                sv_arr = sv_arr[0]
            elif sv_arr.ndim == 2 and sv_arr.shape[1] == 2:
                sv_arr = sv_arr[:, 1]
        top_idx = np.argsort(np.abs(sv_arr))[::-1][:5]
        top_features = [
            {"feature": feature_names[i], "shap_value": float(sv_arr[i])}
            for i in top_idx
        ]
    except Exception:
        top_features = [{"feature": "shap_unavailable", "shap_value": 0.0}]

    low_th = float(threshold_cfg.get("low", 0.5))
    susp_low = float(threshold_cfg.get("suspicious_low_threshold", 0.0001))
    susp_kw = [k.lower() for k in threshold_cfg.get("suspicious_keywords", ["slow", "scan", "brute", "nmap"])]
    sig = (req.source.signature or "").lower()

    resp_policy = determine_response(prob, req.source.src_ip, req.source)

    context_suspicious = any(k in sig for k in susp_kw) and prob >= susp_low
    is_anomaly = (prob >= low_th) or context_suspicious

    if prob >= low_th:
        label = "ATTACK_ANOMALY"
    elif context_suspicious:
        label = "SUSPICIOUS_EVASION_HITL"
    else:
        label = "BENIGN"

    mitre = map_mitre(req.source, is_anomaly)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    return AlertResponse(
        alert_id=f"ALT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}",
        timestamp=datetime.now(timezone.utc).isoformat(),
        source=req.source,
        prediction={
            "model_version": model_version,
            "label": label,
            "threat_score": round(prob, 6),
            "threshold_used": low_th,
            "is_anomaly": is_anomaly
        },
        xai={
            "method": "SHAP_TreeExplainer",
            "top_features": top_features
        },
        mitre_attack=mitre,
        response=resp_policy,
        latency_ms=latency_ms
    )
