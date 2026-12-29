import json, time, requests, statistics

INGEST = "http://ingestor:8000/ingest"
SIEM_STATS = "http://siem-lite:8000/stats"

# Profil fitur (25 fitur CICIDS2017)
# 1. Benign: volume normal, IAT stabil
F_BENIGN = {
  "Flow Duration": 50000, "Flow Bytes/s": 200, "Flow Packets/s": 10,
  "Fwd IAT Total": 50000, "Bwd IAT Total": 45000, "Fwd Header Length": 40,
  "Fwd Header Length.1": 40, "Flow IAT Max": 12000, "Fwd IAT Max": 10000,
  "Idle Max": 100, "Idle Mean": 50, "Idle Min": 0, "Bwd IAT Max": 15000,
  "Bwd IAT Mean": 800, "Fwd IAT Mean": 400, "Bwd IAT Min": 10, "Fwd IAT Min": 5,
  "Flow IAT Std": 3000, "Subflow Bwd Bytes": 400, "Total Length of Bwd Packets": 400,
  "Fwd IAT Std": 1500, "Idle Std": 20, "Flow IAT Mean": 1000, "Bwd IAT Std": 2000,
  "Bwd Header Length": 40
}

# 2a. Attack 1 â€” Port Scan (cepat, banyak paket kecil, durasi singkat)
F_PORTSCAN = {
  "Flow Duration": 2000, "Flow Bytes/s": 8000, "Flow Packets/s": 120,
  "Fwd IAT Total": 2000, "Bwd IAT Total": 1500, "Fwd Header Length": 320,
  "Fwd Header Length.1": 320, "Flow IAT Max": 500, "Fwd IAT Max": 400,
  "Idle Max": 0, "Idle Mean": 0, "Idle Min": 0, "Bwd IAT Max": 600,
  "Bwd IAT Mean": 120, "Fwd IAT Mean": 60, "Bwd IAT Min": 1, "Fwd IAT Min": 1,
  "Flow IAT Std": 200, "Subflow Bwd Bytes": 12000, "Total Length of Bwd Packets": 11000,
  "Fwd IAT Std": 150, "Idle Std": 0, "Flow IAT Mean": 150, "Bwd IAT Std": 180,
  "Bwd Header Length": 320
}

# 2b. Attack 2 â€” SSH Brute Force (cepat, banyak percobaan login)
F_SSH_BRUTE = {
  "Flow Duration": 120000, "Flow Bytes/s": 5000, "Flow Packets/s": 80,
  "Fwd IAT Total": 120000, "Bwd IAT Total": 115000, "Fwd Header Length": 320,
  "Fwd Header Length.1": 320, "Flow IAT Max": 60000, "Fwd IAT Max": 30000,
  "Idle Max": 1000, "Idle Mean": 500, "Idle Min": 0, "Bwd IAT Max": 50000,
  "Bwd IAT Mean": 2500, "Fwd IAT Mean": 1200, "Bwd IAT Min": 10, "Fwd IAT Min": 5,
  "Flow IAT Std": 15000, "Subflow Bwd Bytes": 40000, "Total Length of Bwd Packets": 38000,
  "Fwd IAT Std": 8000, "Idle Std": 100, "Flow IAT Mean": 3000, "Bwd IAT Std": 7000,
  "Bwd Header Length": 320
}

# 3a. Evasion 1 â€” Slow/Stealth Port Scan (interval lebar, byte kecil)
F_EVASION_SCAN = {
  "Flow Duration": 600000, "Flow Bytes/s": 50, "Flow Packets/s": 2,
  "Fwd IAT Total": 600000, "Bwd IAT Total": 580000, "Fwd Header Length": 80,
  "Fwd Header Length.1": 80, "Flow IAT Max": 180000, "Fwd IAT Max": 150000,
  "Idle Max": 30000, "Idle Mean": 10000, "Idle Min": 1000, "Bwd IAT Max": 170000,
  "Bwd IAT Mean": 20000, "Fwd IAT Mean": 15000, "Bwd IAT Min": 500, "Fwd IAT Min": 200,
  "Flow IAT Std": 90000, "Subflow Bwd Bytes": 300, "Total Length of Bwd Packets": 300,
  "Fwd IAT Std": 70000, "Idle Std": 8000, "Flow IAT Mean": 20000, "Bwd IAT Std": 60000,
  "Bwd Header Length": 80
}

# 3b. Evasion 2 â€” Slow-Rate SSH Brute (durasi sangat panjang, rate rendah)
F_EVASION_SLOW_BRUTE = {
  "Flow Duration": 900000, "Flow Bytes/s": 120, "Flow Packets/s": 3,
  "Fwd IAT Total": 900000, "Bwd IAT Total": 880000, "Fwd Header Length": 160,
  "Fwd Header Length.1": 160, "Flow IAT Max": 200000, "Fwd IAT Max": 180000,
  "Idle Max": 60000, "Idle Mean": 20000, "Idle Min": 5000, "Bwd IAT Max": 190000,
  "Bwd IAT Mean": 40000, "Fwd IAT Mean": 30000, "Bwd IAT Min": 2000, "Fwd IAT Min": 1000,
  "Flow IAT Std": 120000, "Subflow Bwd Bytes": 1500, "Total Length of Bwd Packets": 1400,
  "Fwd IAT Std": 100000, "Idle Std": 15000, "Flow IAT Mean": 40000, "Bwd IAT Std": 80000,
  "Bwd Header Length": 160
}

def send(features, src_ip, dst_port, sig, label_hint, stage):
    payload = {
        "features": features,
        "source": {
            "sensor": f"sim-{stage}", "src_ip": src_ip, "src_port": 55000,
            "dst_ip": "172.28.0.10", "dst_port": dst_port, "protocol": "TCP", "signature": sig
        },
        "attack_start_ts": time.time()
    }
    t0 = time.time()
    r = requests.post(INGEST, json=payload, timeout=15).json()
    dt = (time.time() - t0) * 1000
    alert = r["alert"]
    print(f"[{stage}] {label_hint:18s} | score={alert['prediction']['threat_score']:.4f} "
          f"| label={alert['prediction']['label']:14s} | action={alert['response']['action']:16s} "
          f"| mitre={alert['mitre_attack']['technique_id']} | e2e_ms={dt:.1f}")
    return alert

if __name__ == "__main__":
    print("=== STAGE 1: BASELINE (3 benign) ===")
    for i in range(3):
        send(F_BENIGN, f"192.168.56.{110+i}", 443, "http", "BENIGN", "baseline")
        time.sleep(0.05)

    print("\n=== STAGE 2: RED TEAM (2 attacks) ===")
    send(F_PORTSCAN, "192.168.56.201", 80, "nmap-portscan", "PORT_SCAN", "attack")
    time.sleep(0.05)
    send(F_SSH_BRUTE, "192.168.56.202", 22, "ssh-bruteforce", "SSH_BRUTE", "attack")
    time.sleep(0.05)

    print("\n=== STAGE 3: EVASION (2 slow attacks) ===")
    send(F_EVASION_SCAN, "192.168.56.203", 80, "nmap-slow-scan", "SLOW_SCAN", "evasion")
    time.sleep(0.05)
    send(F_EVASION_SLOW_BRUTE, "192.168.56.204", 22, "ssh-slow-brute", "SLOW_BRUTE", "evasion")
    time.sleep(0.05)

    print("\n=== STAGE 4: TUNING CHECK (kirim ulang slow attack dgn signature jelas) ===")
    send(F_EVASION_SLOW_BRUTE, "192.168.56.205", 22, "ssh-slow-brute", "SLOW_BRUTE_RETRY", "tuning")
    time.sleep(0.05)

    print("\n=== SIEM STATS AKHIR ===")
    print(json.dumps(requests.get(SIEM_STATS).json(), indent=2))
