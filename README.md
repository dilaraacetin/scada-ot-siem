# SCADA OT-SIEM — Explainable AI Anomaly Detection & SOC Console

An end-to-end **OT/ICS-SCADA Security Information and Event Management (SIEM)** platform built for critical water management infrastructure (28 OT assets across 7 IEC 62443 zones). It combines **semi-supervised deep time-series/graph anomaly detection**, **domain-unit Explainable AI (XAI)**, **correlated incident triage**, **MITRE ATT&CK for ICS mapping**, and **CEF/Webhook SIEM export**.

---

## Architecture

```text
SNMP v1/v2c + Ping + UDP Syslog (:5514) / Realistic AR(1) Generator
                         │
                         ▼
         Indexed SQLAlchemy Store (SQLite WAL / PostgreSQL)
                         │
                         ▼
   Single-Pass Thread-Safe ModelRegistry (GDN · TranAD · LSTM-AE · AnomTrans)
                         │
         ┌───────────────┴───────────────┐
         ▼                               ▼
  Domain XAI (Expected vs Observed)   K-of-N Hysteresis + POT/Percentile Calibration
         └───────────────┬───────────────┘
                         ▼
      Incident Correlator + Triage State Machine + Immutable Audit Log
                         │
         ┌───────────────┴───────────────┐
         ▼                               ▼
  CEF / JSON Webhook Export      FastAPI REST (/api/v1) + WebSocket (/ws/live)
                                         │
                                         ▼
                          React + TypeScript SOC Console
```

## Key Engineering Highlights

- **4 Deep Learning Detectors vs 3 Classical Baselines:** GDN (Graph Deviation Network), TranAD, LSTM-AE, and Anomaly Transformer evaluated against MAD, PCA Residual, and Isolation Forest across multiple attack severities (`0.05` → `1.00`) using leakage-free temporal splits and tolerance-masked PR-AUC / Point F1 / ROC-AUC.
- **Actionable Explainable AI:** Every detection performs a single forward pass and reports top-5 deviating channels in **raw domain units (Expected vs Observed)** via inverse preprocessing, mapped to **IEC 62443 Zones/Conduits**, plus learned **GDN peer graph correlations** and **Anomaly Transformer association discrepancy**.
- **SIEM Operational Controls:** K-of-N hysteresis alert filter (reduces single-step false positives while firing immediately on severe spikes), incident correlation (merges consecutive hits into one Incident), SOC triage workflow (`OPEN → INVESTIGATING → RESOLVED | FALSE_POSITIVE`), immutable audit logging, and RFC-compliant **CEF** export.
- **Security & Production Hygiene:** Constant-time API key authentication with RBAC (`analyst` vs `admin`), sliding-window rate limiting, HTTP security headers, cross-platform ICMP ping, cold-start SNMP counter delta protection, unified syslog ingestion (`Warning` through `Emergency`), and one-command Docker deployment.

---

## Reproducible Benchmark (Realistic AR(1) Correlated OT Telemetry)

Generated via `python -m app.ml.sweep --seed 99` (300 min clean calibration → frozen 99.5th percentile threshold → 600 min test with 10 multi-protocol OT attacks):

| Model | Kind | Sev 0.05 PR-AUC | Sev 0.15 PR-AUC | Sev 1.00 PR-AUC | Sev 1.00 F1 | Latency / step |
|---|---:|---:|---:|---:|---:|---:|
| **LSTM-AE** | Deep | **0.966** | **0.973** | **1.000** | **1.000** | 0.9 ms |
| **Anomaly Transformer** | Deep | 0.912 | 0.932 | 0.999 | 0.983 | 0.4 ms |
| **TranAD** | Deep | 0.848 | 0.907 | 0.995 | 0.949 | 0.7 ms |
| **GDN** | Deep | 0.699 | 0.788 | 0.892 | 0.609 | 0.6 ms |
| Isolation Forest | Baseline | 0.779 | 0.892 | 0.980 | 0.822 | 0.2 ms |
| PCA Residual | Baseline | 0.816 | 0.891 | 0.985 | 0.297 | <0.1 ms |
| MAD (Robust Z) | Baseline | 0.117 | 0.117 | 0.117 | 0.000 | <0.1 ms |

---

## Quick Start

### Option 1: Docker Compose (Recommended)
```bash
docker compose up --build
```
- **SOC Console:** `http://localhost:3000`
- **FastAPI OpenAPI / Swagger:** `http://localhost:8000/docs`

### Option 2: Local Development
**Backend (Python 3.11+):**
```bash
cd backend
python3.11 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
uvicorn app.main:app --reload --port 8000
```

**Frontend (Node 20+):**
```bash
cd frontend
npm install
npm run dev
```

### Tests, Retraining & Benchmarks
```bash
cd backend
ruff check app tests
pytest -v
python -m app.ml.train --minutes 3000 --epochs 25 --seed 42
python -m app.ml.sweep --seed 99
```

Default development API keys (override via `OT_SIEM_ADMIN_API_KEY` / `OT_SIEM_ANALYST_API_KEY`):
- Admin: `dev-admin-key-change-me`
- Analyst: `dev-analyst-key-change-me`
