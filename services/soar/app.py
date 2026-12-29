import os, json, time, asyncio, subprocess
from typing import Dict, Any
import requests
from fastapi import FastAPI, HTTPException

SIEM_URL = os.environ.get("SIEM_URL", "http://siem-lite:8000")
WHITELIST_PATH = os.environ.get("WHITELIST_PATH", "/app/whitelist.json")
ROLLBACK_SECONDS = int(os.environ.get("ROLLBACK_SECONDS", "300"))

app = FastAPI(title="Fintech SOAR - Graduated Response", version="1.0.0")
blocked_state: Dict[str, Dict[str, Any]] = {}
pending_hitl: Dict[str, Dict[str, Any]] = {}

def load_whitelist():
    try:
        with open(WHITELIST_PATH) as f:
            return set(json.load(f))
    except Exception:
        return {"127.0.0.1", "172.28.0.1", "172.28.0.10"}

def execute_block(src_ip: str):
    cmd = ["iptables", "-I", "INPUT", "-s", src_ip, "-j", "DROP"]
    applied = False
    detail = ""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
        applied = (res.returncode == 0)
        detail = res.stderr.strip() or res.stdout.strip() or "iptables_applied"
    except Exception as e:
        detail = f"simulated_due_to_permission: {e}"
    blocked_state[src_ip] = {
        "blocked_at": time.time(),
        "expires_at": time.time() + ROLLBACK_SECONDS,
        "iptables_applied": applied,
        "detail": detail
    }
    return blocked_state[src_ip]

def remove_block(src_ip: str):
    try:
        subprocess.run(["iptables", "-D", "INPUT", "-s", src_ip, "-j", "DROP"], capture_output=True, timeout=3)
    except Exception:
        pass
    return blocked_state.pop(src_ip, None)

async def auto_rollback(src_ip: str, delay: int):
    await asyncio.sleep(delay)
    if src_ip in blocked_state:
        remove_block(src_ip)

def notify_siem_mttr(alert_id: str):
    try:
        requests.post(f"{SIEM_URL}/alerts/{alert_id}/response_ts", json={"response_ts": time.time()}, timeout=3)
    except Exception:
        pass

@app.get("/health")
def health():
    return {"status": "ok", "component": "soar", "rollback_seconds": ROLLBACK_SECONDS, "blocked_count": len(blocked_state)}

@app.post("/respond")
async def respond(payload: Dict[str, Any]):
    alert = payload.get("alert", payload)
    src_ip = alert.get("source", {}).get("src_ip", "unknown")
    action = alert.get("response", {}).get("action", "LOG_ONLY")
    alert_id = alert.get("alert_id", "UNKNOWN")
    wl = load_whitelist()

    if src_ip in wl:
        outcome = {"executed_action": "ALLOW_WHITELISTED", "reason": "ip_in_whitelist"}
    elif action == "BLOCK_IP_PENDING":
        blk = execute_block(src_ip)
        asyncio.create_task(auto_rollback(src_ip, ROLLBACK_SECONDS))
        outcome = {"executed_action": "BLOCKED_TEMPORARILY", "rollback_in_s": ROLLBACK_SECONDS, "detail": blk}
    elif action == "ESCALATE_HITL":
        pending_hitl[alert_id] = {"alert": alert, "created_at": time.time()}
        outcome = {"executed_action": "PENDING_HITL", "ticket_id": alert_id}
    else:
        outcome = {"executed_action": "LOGGED_ONLY"}

    notify_siem_mttr(alert_id)
    return {"alert_id": alert_id, "src_ip": src_ip, "outcome": outcome}

@app.post("/hitl/{alert_id}/{decision}")
async def hitl_decision(alert_id: str, decision: str):
    if alert_id not in pending_hitl:
        raise HTTPException(status_code=404, detail="Alert tidak ada di antrean HITL")
    alert = pending_hitl.pop(alert_id)["alert"]
    src_ip = alert.get("source", {}).get("src_ip", "unknown")
    if decision == "approve":
        blk = execute_block(src_ip)
        asyncio.create_task(auto_rollback(src_ip, ROLLBACK_SECONDS))
        notify_siem_mttr(alert_id)
        return {"alert_id": alert_id, "decision": "APPROVED", "action": "BLOCKED_TEMPORARILY", "detail": blk}
    else:
        notify_siem_mttr(alert_id)
        return {"alert_id": alert_id, "decision": "REJECTED", "action": "LOG_ONLY"}

@app.post("/unblock/{src_ip}")
def manual_unblock(src_ip: str):
    removed = remove_block(src_ip)
    return {"src_ip": src_ip, "unblocked": removed is not None}

@app.get("/blocked")
def list_blocked():
    return {"blocked": blocked_state, "pending_hitl": list(pending_hitl.keys())}
