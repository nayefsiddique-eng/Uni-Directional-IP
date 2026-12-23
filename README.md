<p align="center">
  <img src="assets/branding/banner.svg" alt="AEGIS TRAFFIC INTELLIGENCE — 1-WAY DATA DIODE NIDS" width="100%"/>
</p>

<p align="center">
  <a href="#working-product-showcase">Demo</a> ·
  <a href="#system-architecture-overview">Overview</a> ·
  <a href="#system-architecture-overview">Architecture</a> ·
  <a href="#5-quick-start-execution-guide">Quickstart</a> ·
  <a href="#4-key-endpoints-interactive-soc-dashboard">API</a> ·
  <a href="#security-contribution-governance">Security</a>
</p>

---

**AEGIS TRAFFIC INTELLIGENCE** — Passive traffic capture, multi-signal ML fusion & SOC dashboard downstream of a data diode.

## Working Product Showcase

<p align="center">
  <img src="assets/demos/demo.gif" alt="AEGIS TRAFFIC INTELLIGENCE Live Demonstration" width="92%"/>
</p>

| Live Detection | Mobile |
| :---: | :---: |
| ![Live Detection](assets/screenshots/live-detection.png) | ![Mobile](assets/screenshots/mobile.png) |

| Overview |
| :---: |
| ![Overview](assets/screenshots/overview.png) |

---

## Problem Statement

Air-gapped and critical-infrastructure enclaves behind 1-way hardware data diodes cannot run interactive active scanners and require passive, explainable traffic analysis.

## Proposed Solution

Aegis operates strictly downstream of a 1-way diode, reconstructing 5-tuple flows, extracting DNS/TLS/JA3 behavioral features, fusing 3 ML detectors with false-positive suppression, and streaming incidents to a live SOC dashboard.

---

## Core Capabilities

- Passive PCAP/live packet capture with malformed packet resilience and 5-tuple flow aggregation
- Multi-signal detection: supervised DDoS/scan classifiers, IsolationForest, and C2 periodicity detector
- Feature attribution explainer layer and synthetic 6-category attack injector for SOC testing

---

## System Architecture Overview

<p align="center">
  <img src="docs/architecture/system-architecture.svg" alt="Uni-Directional-IP System Architecture" width="100%"/>
</p>

---

## 1. Overview

This repository contains the complete, production-grade implementation of the **Aegis Passive Network Security & Threat Intelligence Platform**. Designed to operate downstream of a **1-way Data Diode**, the system ingests raw network frames, extracts high-dimensional behavioral features, evaluates threats using multi-signal detection engines, computes rule-based feature attributions, and streams real-time threat intelligence to an interactive SOC Analyst Web Dashboard.

---

## 2. Full System Architecture

### Modular Integrated Architecture
```mermaid
flowchart TD
    subgraph ProtectedNetwork["Protected Network Zone"]
        PN[Raw Network Traffic]
    end

    subgraph HardwareDiode["Hardware Isolation"]
        DD["Data Diode (1-Way Hardware Transmitter)"]
    end

    subgraph IngestionSubsystem["Traffic & Data Engineering Subsystem"]
        direction TB
        PS["Passive Packet Sniffer (Live / PCAP)"]
        MH["Malformed Packet Handler & Anomaly Logger"]
        FA["5-Tuple Flow Aggregator"]
        FE["Feature Extractor (Size, IAT, DNS, TLS/JA3, Fan-Out)"]
        SAI["Synthetic Attack Injector (6 Attack Categories)"]
    end

    subgraph IntelligenceSubsystem["AI/ML & Threat Detection Intelligence"]
        direction TB
        SD["Supervised Heuristic Classifiers (DDoS, Scanning, Exfiltration)"]
        UD["Unsupervised Isolation Forest (Zero-Day Anomalies)"]
        SEQ["Sequence & Signal Detector (C2 & DGA/DNS)"]
        EFE["Evidence Fusion Engine & Confidence Scorer"]
        FAE["Feature Attribution Explainer Layer"]
        FPS["False-Positive Suppression Tracker"]
    end

    subgraph PlatformSubsystem["Platform Delivery & SOC Dashboard"]
        direction TB
        API["FastAPI REST & WebSocket Streaming Server"]
        DB[("SQLite Persistent Storage / Optional PostgreSQL")]
        NEO[("In-Memory Topology Graph / Optional Neo4j")]
        DASH["Interactive Dark-Mode SOC Analyst Dashboard"]
        DC["Docker Compose Multi-Container Stack"]
    end

    PN --> DD
    DD -->|Read-Only Frames| PS
    SAI -->|Synthetic Attack PCAP / Stream| PS
    
    PS --> MH
    MH --> FA
    FA --> FE
    
    FE -->|FlowRecord Stream| SD
    FE -->|FlowRecord Stream| UD
    FE -->|FlowRecord Stream| SEQ
    
    SD --> EFE
    UD --> EFE
    SEQ --> EFE
    
    EFE --> FAE
    EFE --> FPS
    
    FAE -->|Scored Incident| API
    FPS -->|Suppression Audit| API
    
    API --> DB
    API --> NEO
    API -->|WebSocket /ws/live| DASH
```

---

## 3. Subsystem Architecture & Ownership

### Traffic & Data Engineering Subsystem
> **Scope:** *Passive ingestion, 5-tuple flow reconstruction, feature extraction engine, synthetic attack injector, public dataset normalizer.*

### AI/ML & Detection Intelligence Subsystem
> **Scope:** *Supervised threat classification, Isolation Forest zero-day anomaly detection, C2 periodicity analysis, Evidence Fusion Engine, feature attribution explainer, false-positive suppression.*

### Platform Delivery & SOC Dashboard Subsystem
> **Scope:** *FastAPI REST API, WebSocket event broadcaster, persistent SQLite database default (with optional PostgreSQL & Neo4j graph connectors), interactive SOC Analyst Web Dashboard, Docker Compose orchestration.*

---

## 4. Key Endpoints & Interactive SOC Dashboard

### FastAPI Endpoints
* `GET /`: Serves the interactive dark-mode Web Dashboard.
* `GET /api/v1/health`: Returns system health, pipeline status, and active WebSockets.
* `GET /api/v1/stats`: Returns processed flow count, incident metrics, and suppression stats.
* `GET /api/v1/incidents`: Fetches recent feature-attributed threat incidents.
* `GET /api/v1/topology`: Returns network host graph nodes and attack edges.
* `POST /api/v1/inject-attack?category=...`: Triggers live synthetic attack injection across all 6 categories (`ddos`, `c2_beaconing`, `dga_dns_tunneling`, `malware_tls`, `port_scan`, `data_exfiltration`).
* `WebSocket /ws/live`: Live stream broadcasting flow metrics and scored incidents.

---

## 5. Quick Start & Execution Guide

### Installation & Setup
```bash
# Clone the repository
git clone https://github.com/nayefsiddique-eng/Uni-Directional-IP.git
cd Uni-Directional-IP

# Install dependencies (includes scapy, fastapi, uvicorn, scikit-learn, websockets, httpx)
pip install -r requirements.txt
```

### Launch FastAPI Server & SOC Web Dashboard
```bash
python -m uvicorn src.platform.api_server:app --host 0.0.0.0 --port 8000
```
Open **`http://localhost:8000`** in your browser to view the interactive SOC Analyst Dashboard.

### Run One-Click Interactive Demo
```bash
python run_demo.py
```

### Run 100% Automated Test Suite
```bash
pytest -v
```

### Launch Multi-Container Docker Stack
```bash
docker-compose up --build
```

---

## 6. Verification Results

```text
============================= test session starts =============================
platform win32 -- Python 3.12.8, pytest-9.1.1, pluggy-1.6.0
collected 13 items

tests/test_capture.py::test_pcap_read_and_passive_sniff PASSED           [  7%]
tests/test_datasets.py::test_cicids_dataset_loader PASSED                [ 15%]
tests/test_features.py::test_dns_analyzer_entropy_and_tunneling PASSED   [ 23%]
tests/test_features.py::test_flow_aggregation_and_features PASSED        [ 30%]
tests/test_fusion_explain.py::test_evidence_fusion_engine PASSED         [ 38%]
tests/test_injector.py::test_synthetic_injector_all_categories PASSED    [ 46%]
tests/test_malformed.py::test_malformed_packet_resilience PASSED         [ 53%]
tests/test_ml_detectors.py::test_supervised_detector_ddos_and_portscan PASSED [ 61%]
tests/test_ml_detectors.py::test_sequence_detector_c2_and_dns PASSED     [ 69%]
tests/test_ml_detectors.py::test_unsupervised_detector PASSED            [ 76%]
tests/test_platform_api.py::test_api_health PASSED                       [ 84%]
tests/test_platform_api.py::test_api_stats PASSED                        [ 92%]
tests/test_platform_api.py::test_inject_attack_endpoint PASSED           [100%]

================== 13 passed in 104.88s (0:01:44) ==================
```

---

## Security & Contribution Governance

- Vulnerability reporting: [`SECURITY.md`](SECURITY.md)
- Contribution workflow: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Change history: [`CHANGELOG.md`](CHANGELOG.md)
