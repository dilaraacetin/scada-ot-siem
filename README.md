# SCADA OT-SIEM — Explainable AI OT/ICS Security Operations Platform

An end-to-end **OT/ICS-SCADA Security Information and Event Management (SIEM)** platform built for critical water management infrastructure (**28 OT assets** — Siemens PLCs, SCALANCE switches, HMIs, and OT firewalls — segmented across **7 IEC 62443 zones and conduits**).

It combines **Hybrid Detection** (deterministic OT signatures + IEC 62443 zone-to-zone conduit policies + **2-of-3 semi-supervised deep anomaly ensemble**), **domain-unit Explainable AI (XAI)**, **Siemens ProductCERT firmware/CVE enrichment**, **Dragos-inspired `NOW / NEXT / MONITOR` triage**, **MITRE ATT&CK for ICS interactive playbooks**, and **CEF/Webhook export**.

---

## SOC Operations Console

![SCADA OT-SIEM Security Overview](docs/screenshots/overview.png)

| Incident Triage, Attack Chains & CVE Enrichment | Siemens ProductCERT / OT Firmware CVEs |
| :---: | :---: |
| ![Incident Triage Queue and Attack Chains](docs/screenshots/incidents-triage.png) | ![OT Infrastructure Vulnerabilities](docs/screenshots/infrastructure-cves.png) |

| Detection Lab — 10-Seed Reproducible ML Benchmarks (95% CI) |
| :---: |
| ![Detection Lab Model Benchmarks](docs/screenshots/detection-lab-benchmarks.png) |

---

## System Architecture

```text
Live Lab (SNMP v1/v2c + Cross-Platform ICMP/Ports + UDP Syslog :5514)
        OR Realistic AR(1) Correlated OT Telemetry Simulator
                                 │
                                 ▼
        Indexed SQLAlchemy 2.0 Store (SQLite WAL / PostgreSQL)
                                 │
              ┌──────────────────┴──────────────────┐
              ▼                                     ▼
  Deterministic Hybrid Rule Engine      Single-Pass Thread-Safe ModelRegistry
  • OT Signature Rules (OT-SIG-001..4)  • GDN · TranAD · LSTM-AE · AnomTrans
  • IEC 62443 Conduit Isolation Policy  • 2-of-3 Ensemble Consensus Voting
              └──────────────────┬──────────────────┘
                                 ▼
     POT / Percentile Auto-Calibration + K-of-N Hysteresis + FP Suppression
                                 │
              ┌──────────────────┴──────────────────┐
              ▼                                     ▼
  Domain-Unit XAI (Expected vs Obs)     Siemens Firmware / ProductCERT CVE Match
  & GDN Learned Peer Correlations       + MITRE ATT&CK for ICS Playbooks
              └──────────────────┬──────────────────┘
                                 ▼
  Incident Correlator · NOW/NEXT/MONITOR Triage · Audit Trail · CEF / Webhook
                                 │
                                 ▼
         FastAPI REST (/api/v1) + WebSocket (/ws/live) → React/TS SOC Console
```

---

## Key Engineering Highlights

- **Hybrid Detection (`Rule + Conduit Policy + ML Ensemble`):** Known high-confidence patterns (SNMP brute-force, unauthorized Modbus/SNMP writes, multi-port scans, link drops) and **IEC 62443 cross-segment conduit violations** (`Wastewater ↔ Potable Water`) fire deterministically, while subtle/unknown anomalies are caught by a **2-of-3 Deep Anomaly Ensemble** (`LSTM-AE + TranAD + GDN`). Every incident transparently reports its detection source (`HYBRID`, `CONDUIT`, `RULE`, or `ML`).
- **Asset Vulnerability Intelligence (Siemens ProductCERT / CVE):** Enriches all 28 OT assets with vendor firmware metadata and matches unpatched advisories (e.g., `CVE-2022-38465` / `SSA-568427` CVSS 9.3 on `SIMATIC S7-1200 v4.4.1`, `CVE-2023-27997` CVSS 9.8 on unpatched firewalls), automatically elevating alerts on vulnerable controllers to **`NOW`** priority.
- **False-Positive Engineering:** Combines **2-of-3 Ensemble consensus**, **K-of-N hysteresis filtering**, **POT (Extreme Value GPD) / Robust Percentile auto-calibration**, opt-in **60-minute FP signature suppression**, and **timed zone/device maintenance mutes** with mandatory change-ticket justification.
- **Decision-First SOC Console (ISA-101 / ISA-18.2 Inspired):** Calm, uncluttered **React + TypeScript + Tailwind CSS** console featuring a single unified status strip, interactive IEC 62443 zone topology map, `Priority Triage — Start Here`, **Attack Chains** grouping by OT asset, **interactive MITRE OT response playbooks**, progressive-disclosure XAI (plain-language root cause + log-scaled horizontal baseline-multiple chart), isolated red-team **Attack Simulator** (`SIMULATED` tagging), safe bulk triage with mandatory reason + Undo, and hardened header-only API key **RBAC (`Admin` vs `Analyst`)**, SSRF-guarded async webhooks, IPv4 validation, and proxy-aware rate limiting.

---

## Reproducible 10-Seed Benchmark (300 Attack Windows · 95% CI)

Generated via `python -m app.ml.sweep --seed 101 --n-seeds 10` (300-min clean calibration → frozen 99.5th percentile threshold → 600-min test with 10 multi-protocol OT attacks per seed across 10 independent seeds). Primary metrics use range-buffered **VUS-PR** (TSB-AD standard) and **point-wise PR-AUC / F1** — avoiding Point-Adjustment inflation, as verified by the **Random Control** baseline:

### Severity 1.00 — Deep Models vs Classical & Random Baselines

| Model | Kind | VUS-PR (±95% CI) | PR-AUC (±95% CI) | Point F1 (±95% CI) | Event Recall | False Alarms / hr | Latency |
|---|---:|---:|---:|---:|---:|---:|---:|
| **LSTM-AE** | Deep | 0.709 ±0.006 | **0.999 ±0.002** | **0.987 ±0.008** | **1.000** | **0.09** | 0.63 ms |
| **Ensemble (2-of-3)** | Deep | 0.703 ±0.007 | 0.987 ±0.005 | 0.910 ±0.020 | 0.970 | **0.09** | 1.57 ms |
| **Anomaly Transformer** | Deep | **0.740 ±0.003** | 0.988 ±0.007 | 0.909 ±0.028 | 0.960 | 0.11 | 0.25 ms |
| **TranAD** | Deep | 0.679 ±0.011 | 0.958 ±0.015 | 0.869 ±0.026 | 0.930 | 0.26 | 0.48 ms |
| **GDN** | Deep | 0.648 ±0.011 | 0.891 ±0.023 | 0.647 ±0.037 | 0.590 | 0.10 | 0.46 ms |
| Isolation Forest | Baseline | 0.731 ±0.013 | 0.965 ±0.019 | 0.483 ±0.145 | 0.990 | 19.73 | 0.01 ms |
| PCA Residual | Baseline | 0.745 ±0.003 | 0.986 ±0.009 | 0.291 ±0.017 | 1.000 | 32.82 | <0.01 ms |
| MAD (Robust Z) | Baseline | 0.194 ±0.002 | 0.118 ±0.002 | N/A | 0.000 | 0.00 | <0.01 ms |
| Random Control | Baseline | 0.179 ±0.009 | 0.103 ±0.006 | 0.061 ±0.000 | 0.010 | 0.29 | 0.01 ms |

> **Key Operational Takeaway:** Classical baselines (`Isolation Forest`, `PCA Residual`) achieve strong threshold-free ranking, yet generate **19.7–32.8 false alarms/hour** operationally under frozen percentile calibration. Deep models and the **2-of-3 Ensemble** reduce false alarms by **>200×** to **0.09 FA/hr** while preserving `0.97–1.00` event recall.

### Ensemble Ablation & Benign Operational Fault FP Test (10 Seeds)

- **Ablation (`sev=1.00`):** Full 3-member Ensemble (`F1 0.910 ±0.020`, `Event Recall 0.970`, `0.09 FA/hr`) vs Without GDN (`F1 0.896 ±0.021`, `Event Recall 0.930`) vs Without TranAD (`F1 0.657 ±0.043`) vs Without LSTM-AE (`F1 0.625 ±0.036`). Including GDN improves both F1 and event recall while supplying learned graph peer correlations for XAI.
- **Benign Operational Fault Stress Test (10h attack-free telemetry + 6 harmless maintenance/flap/poll blips per seed):** **Ensemble (2-of-3)** maintains **`0.07 ±0.07 FA/hr`** (`0.70 FPs / 10h`), cutting false alarms by **4× vs TranAD** (`0.28 FA/hr`) and by **53% vs Anomaly Transformer** (`0.15 FA/hr`).

---

## Quick Start

### Option 1: Docker Compose (Recommended)
```bash
docker compose up -d --build
```
- **SOC Operations Console:** `http://localhost:3000`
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

### Tests, Retraining & Reproducible Benchmarks
```bash
# Backend lint + 36 tests (API, RBAC, SSRF, Rate Limiting, ML Strategy OCP, Calibration, Evaluation, FP Controls, Hybrid Rules & CVE)
cd backend
ruff check app tests
pytest -v

# Re-run 10-seed benchmark sweep (writes backend/artifacts/benchmark_summary.json)
python -m app.ml.sweep --seed 101 --n-seeds 10

# Frontend lint, typecheck, 18 unit tests & production build
cd ../frontend
npm run lint && npm run typecheck && npm test && npm run build
```

Default development API keys (see [`.env.example`](.env.example); override via `OT_SIEM_ADMIN_API_KEY` / `OT_SIEM_ANALYST_API_KEY` — REST endpoints accept keys strictly via the `X-API-Key` header):
- **Admin:** `dev-admin-key-change-me`
- **Analyst:** `dev-analyst-key-change-me`

---

## Limitations & Production Roadmap

This platform is designed as an end-to-end reference OT-SIEM architecture and benchmark suite. Key current boundaries and planned production upgrades:

- **Sim-to-Real Validation:** The deep models and 10-seed benchmarks are trained and evaluated on the correlated AR(1) synthetic OT generator (`RealisticTelemetryGenerator`). Next milestone: external validation against real water-treatment ICS datasets (**SWaT** and **WADI**) to quantify real-world generalization.
- **Fixed 28-Asset / 224-Channel ML Schema:** Newly registered devices via `POST /api/v1/devices` are tracked in asset inventory, CVE matching, and lab telemetry, while the pretrained neural weights expect the 28-device (`224`-channel) topology. Supporting dynamic plant topologies requires per-zone/device model partitioning or automated retraining triggers.
- **Conduit Telemetry vs. Network DPI:** Cross-segment conduit violations (`OT-CONDUIT-001`) currently infer cross-segment intrusion from simultaneous multi-segment rule triggers rather than raw L3/L4 flow tuples. Production deployments should ingest NetFlow/IPFIX or passive Zeek/Modbus DPI spans.
- **Horizontal Scaling & Migrations:** Collector loops, WebSocket fan-out, hysteresis filters, and rate-limit buckets currently run in-process for single-node Docker simplicity (and pretrained `.pt` weights totaling ~6.5 MB are bundled in-repo for zero-friction `docker compose up`). Multi-plant scale-out would split collectors via Redis Streams/Kafka, move time-series storage to PostgreSQL/TimescaleDB with Alembic migrations, and externalize model artifacts to an object store or Git LFS.

## License

Released under the [MIT License](LICENSE).
