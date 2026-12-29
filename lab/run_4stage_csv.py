import os, json, time, requests
import pandas as pd

INGEST = "http://ingestor:8000/ingest"
SIEM_STATS = "http://siem-lite:8000/stats"
CSV_PATH = "/app/artifacts/test_predictions_sample.csv"
FEAT_PATH = "/app/artifacts/feature_list.json"

features_list = json.load(open(FEAT_PATH))
df = pd.read_csv(CSV_PATH)
benign_df = df[df["true_label"] == 0]
attack_df = df[df["true_label"] == 1]

a_row = attack_df.iloc[0]
b_row = attack_df.iloc[min(1, len(attack_df) - 1)]

def row_to_feats(row):
    return {f: (float(row[f]) if pd.notna(row[f]) else 0.0) for f in features_list}

def make_evasion(row):
    f = row_to_feats(row)
    time_keys = ["Flow Duration", "Fwd IAT Total", "Bwd IAT Total", "Flow IAT Max", "Fwd IAT Max", "Bwd IAT Max"]
    vol_keys = ["Flow Bytes/s", "Flow Packets/s", "Subflow Bwd Bytes", "Total Length of Bwd Packets", "Bwd Header Length", "Fwd Header Length"]
    for k in time_keys:
        f[k] = f[k] * 10.0 + 500.0
    for k in vol_keys:
        f[k] = f[k] * 0.08
    return f

def send(feats, src_ip, dst_port, sig, stage, hint):
    payload = {
        "features": feats,
        "source": {
            "sensor": f"csv-{stage}", "src_ip": src_ip, "src_port": 56000,
            "dst_ip": "172.28.0.10", "dst_port": dst_port, "protocol": "TCP", "signature": sig
        },
        "attack_start_ts": time.time() - 0.02
    }
    t0 = time.time()
    r = requests.post(INGEST, json=payload, timeout=20).json()
    dt = (time.time() - t0) * 1000
    a = r["alert"]
    siem = r.get("siem", {})
    soar = r.get("soar", {}).get("outcome", {})
    print(f"[{stage:8s}] {hint:18s} | score={a['prediction']['threat_score']:.6f} "
          f"| label={a['prediction']['label']:24s} | act={a['response']['action']:17s} "
          f"| mitre={a['mitre_attack']['technique_id']:9s} | mttd={siem.get('mttd_ms')}ms "
          f"| soar={soar.get('executed_action')} | e2e={dt:.1f}ms")
    return a

print("=== STAGE 4: POST-TUNING REPLAY EVASION ===")
send(make_evasion(a_row), "192.168.56.213", 80, "nmap-slow-scan", "tuning", "SLOW_SCAN_TUNED")
time.sleep(0.05)
send(make_evasion(b_row), "192.168.56.214", 22, "ssh-slow-brute", "tuning", "SLOW_SSH_TUNED")
time.sleep(0.05)
send(row_to_feats(benign_df.iloc[0]), "192.168.56.115", 443, "http", "tuning", "BENIGN_TUNED")
time.sleep(0.05)

print("\n=== SIEM STATS ===")
print(json.dumps(requests.get(SIEM_STATS, timeout=10).json(), indent=2))