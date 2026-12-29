# Fintech AI-SOC — End-to-End 5-Layer AI-Driven Intrusion Detection & Automated Response

Prototipe sistem keamanan siber berbasis AI 5 lapisan untuk infrastruktur API fintech, mencakup pengumpulan telemetri, pra-pemrosesan fitur, inferensi XGBoost + SHAP (Explainable AI), korelasi SIEM (MITRE ATT&CK), serta SOAR dengan *Context-Aware Graduated Response* dan *Human-in-the-Loop* (HITL).

## Arsitektur 5 Lapisan
1. **Layer 1 — Data Collection:** Replay CSV/PCAP CICIDS2017 & target lab (`lab-victim` SSH/HTTP).
2. **Layer 2 — Ingestion & Preprocessing (`lab-ingestor :8004`):** Validasi numerik (`safe_float`), pemetaan 25 fitur, orkestrasi REST ke AI/SIEM/SOAR.
3. **Layer 3 — AI Inference Engine (`lab-ai-engine :8001`):** FastAPI + XGBoost (150 trees) + SHAP `TreeExplainer` + kebijakan `graduated_v2_context_aware`.
4. **Layer 4 — SIEM & Correlation (`lab-siem :8002`):** SQLite alert store, pemetaan MITRE ATT&CK, kalkulasi MTTD/MTTR, dasbor HTML (`/dashboard`).
5. **Layer 5 — SOAR (`lab-soar :8003`):** Whitelist, antrean HITL (`/hitl/{alert_id}/approve|reject`), eksekusi `iptables DROP` + auto-rollback 300 detik.

## Ringkasan Hasil Utama
- **Dataset:** CICIDS2017 subset (114.645 train / 28.662 test, 25 fitur numerik).
- **Offline Metrics (threshold 0.50):** Precision `0.9953`, Recall `0.9959`, F1-Score `0.9956`, FPR `0.0917%`, ROC-AUC `0.99988`.
- **Warm Inference Latency:** `17.52–18.32 ms` (cold start `108.5–157.1 ms`).
- **End-to-End Evaluation:** Serangan *high-confidence* (Port Scan T1046, SSH Brute Force T1110.001) diblokir otomatis dalam `23.62–59.02 ms`; *evasion slow-rate* dieskalasi aman ke HITL tanpa False Positive pada baseline.
- **Firewall Enforcement:** `iptables_applied=true` terverifikasi dengan rollback otomatis 300 detik.

## Struktur Repositori
```text
.
├── artifacts/               # Model XGBoost, feature list, threshold config, metrics, SHAP
├── docs/                    # EVIDENCE_LOG.md & gambar pendukung paper (fig1–fig4)
├── lab/                     # Skrip pengujian 4 tahap (run_4stage_csv.py)
├── services/
│   ├── ai-engine/           # Layer 3 (FastAPI + XGBoost + SHAP)
│   ├── ingestor/            # Layer 2 (Preprocessing + Orchestrator)
│   ├── siem-lite/           # Layer 4 (SQLite SIEM + Dashboard)
│   └── soar/                # Layer 5 (Graduated Response + HITL + iptables)
└── docker-compose.yml       # Orkestrasi 6 container pada labnet 172.28.0.0/24

> Catatan: Ambil `<ALERT_ID>` secara otomatis dari respons `GET /blocked` (field `pending_hitl`), bukan ditulis harfiah. Di PowerShell gunakan `Invoke-RestMethod -Method POST`.