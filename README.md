<p align="center">
  <img src="assets/branding/banner.svg" alt="AEGIS TRAFFIC INTELLIGENCE — 1-WAY DATA DIODE NIDS" width="100%"/>
</p>

<p align="center">
  <a href="#problem-statement">Problem</a> ·
  <a href="#proposed-solution">Solution</a> ·
  <a href="#core-capabilities">Capabilities</a> ·
  <a href="#system-architecture">Architecture</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#testing--evaluation">Testing</a> ·
  <a href="#security-considerations">Security</a>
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

## System Architecture

<p align="center">
  <img src="docs/architecture/system-architecture.svg" alt="AEGIS TRAFFIC INTELLIGENCE System Architecture" width="100%"/>
</p>

```mermaid
flowchart LR
  Diode[1-Way Data Diode] --> Sniff[Passive Sniffer & Flow Agg]
  Sniff --> FE[DNS / TLS / JA3 Features]
  FE --> Fusion[Evidence Fusion + FP Suppression]
  Fusion -->|WebSocket /ws/live| SOC[SOC Topology Dashboard]
```

---

## Technology Stack

Python 3.12+, FastAPI, Scapy, Scikit-Learn, WebSockets, Docker

---

## Installation

```bash
git clone https://github.com/nayefsiddique-eng/Uni-Directional-IP.git
cd Uni-Directional-IP && pip install -r requirements.txt
python -m uvicorn src.platform.api_server:app --host 127.0.0.1 --port 8000
```

See [`.env.example`](.env.example) for required environment variables and [`CONTRIBUTING.md`](CONTRIBUTING.md) for development guidelines.

## API & Interactive Documentation

When running locally, interactive OpenAPI / Swagger documentation is served at `http://127.0.0.1:8000/docs`.

---

## Testing & Evaluation

- **Automated Suite:** `13/13` `pytest -v` tests passing across packet capture, CICIDS loader, DNS entropy, evidence fusion, attack injector, and FastAPI endpoints.

---

## Security Considerations

Designed for read-only passive ingestion downstream of hardware isolation; synthetic attack injection endpoints should remain disabled or authenticated in production.

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting and disclosure practices.

## Known Limitations

Default SQLite persistence and in-memory topology graph target single-node evaluation.

## Roadmap

- Native PostgreSQL/Neo4j persistence connectors for multi-enclave deployments
