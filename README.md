# 🛡️ NETCORE — Network Threat Detection & Automated Response

> **NETCORE: An Intelligent Cognitive Framework for Real-Time Network Threat Detection and Automated Response**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-green?logo=fastapi)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18.2-61DAFB?logo=react)](https://reactjs.org)
[![Redis](https://img.shields.io/badge/Redis-7.x-red?logo=redis)](https://redis.io)
[![Kafka](https://img.shields.io/badge/Apache%20Kafka-Latest-231F20?logo=apache-kafka)](https://kafka.apache.org)
[![TensorFlow](https://img.shields.io/badge/TensorFlow-2.x-FF6F00?logo=tensorflow)](https://tensorflow.org)
[![License](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

---

## 📖 Table of Contents

1. [Overview](#-overview)
2. [Key Features](#-key-features)
3. [System Architecture](#-system-architecture)
4. [Technology Stack](#-technology-stack)
5. [Project Structure](#-project-structure)
6. [How It Works](#-how-it-works)
7. [Machine Learning & AI Modules](#-machine-learning--ai-modules)
8. [Security Modules](#-security-modules)
9. [Compliance & Auditing](#-compliance--auditing)
10. [Dashboard & API](#-dashboard--api)
11. [Getting Started](#-getting-started)
12. [Configuration](#-configuration)
13. [Running the System](#-running-the-system)
14. [API Reference](#-api-reference)
15. [Testing](#-testing)

---

## 🔍 Overview

**NETCORE** is a production-grade, full-stack cybersecurity platform built for **real-time network traffic analysis, anomaly detection, automated incident response, and compliance monitoring**. It is designed for Security Operations Center (SOC) analysts, network security engineers, and cybersecurity researchers.

The system captures raw network packets, processes them through a multi-stage ML pipeline (Ensemble + LSTM/CNN + GAN), maps detections to the **MITRE ATT&CK Framework**, and automatically responds to threats — all visualized through a sleek React-based SOC dashboard.

### Core Capabilities at a Glance

| Capability | Description |
|---|---|
| 🌐 Packet Capture | Live network packet capture with Scapy |
| 🤖 ML Detection | Ensemble (RF + XGBoost + Isolation Forest) |
| 🧠 Deep Learning | LSTM & CNN-based behavioral analysis |
| 👾 GAN Zero-Day | AnoGAN-style unsupervised zero-day detection |
| 🗺️ MITRE ATT&CK | Full TTP mapping for all detected threats |
| 🔐 Zero Trust | Device trust scoring & policy enforcement |
| 📋 Compliance | PCI-DSS, GDPR, HIPAA, ISO 27001 auditing |
| ⛓️ Blockchain | Immutable audit trail for all security events |
| 🚨 Auto-Response | Automated IP blocking, quarantine, alerting |
| 🌍 Geo Mapping | Real-time geographic attack visualization |

---

## ✨ Key Features

### 1. Real-Time Packet Capture & Feature Extraction
- Captures live traffic from any network interface using **Scapy**
- Parses TCP, UDP, ICMP packets and extracts TLS/SSL handshake data
- Computes 12 flow-level statistical features including packet rates, byte sizes, inter-arrival times
- Streams packet data to **Apache Kafka** for distributed processing

### 2. Multi-Model Ensemble Anomaly Detection
- **Random Forest** — supervised classification for known attack patterns
- **XGBoost** — gradient boosting for high-precision detection
- **Isolation Forest** — unsupervised detection for novel anomalies
- Custom `EnsemblePredictor` uses majority voting with probability averaging
- Detects: DDoS, port scans, data exfiltration, DNS tunneling, and more

### 3. Deep Learning Detection (LSTM & CNN)
- **LSTM** models capture temporal sequence patterns in traffic flows
- **CNN** models identify local spatial features within packet sequences
- Both models are trained on the same 12-feature flow profiles
- Deep learning scores are fused with ensemble scores for a final verdict

### 4. GAN-Based Zero-Day Detection (AnoGAN Style)
- Generator & Discriminator trained **exclusively on normal traffic**
- Zero-day attacks are flagged because they fail to "look normal" to the Discriminator
- Anomaly threshold tunable (default: 0.7)
- Synthetic zero-day samples can be generated on-demand for testing
- Achieved **96.5% detection rate** and **95.0% overall accuracy** during evaluation

### 5. MITRE ATT&CK Integration
- Every alert is automatically mapped to a MITRE ATT&CK **Tactic**, **Technique**, and **Kill Chain Phase**
- Supports 11 MITRE Tactics (TA0001–TA0011) and 12+ Techniques
- Full ATT&CK matrix view with per-tactic detection counts
- Kill chain progress tracking to identify multi-stage attack campaigns

### 6. User & Entity Behavior Analytics (UEBA)
- Learns behavioral baselines for each user or IP entity
- Detects deviations using statistical anomaly scoring
- Peer group analysis (compares entities to similar groups)
- Tracks high-risk users with escalating risk scores over time

### 7. Zero-Trust Architecture
- **Device fingerprinting** — identifies devices by OS, MAC, DHCP attributes
- **Continuous trust scoring** — dynamically calculated per-IP trust scores
- **Policy engine** — enforces access decisions based on trust, context, and risk
- Devices below trust threshold are auto-quarantined

### 8. Micro-Segmentation & Quarantine
- Suspicious devices are quarantined into isolation network segments
- Quarantine is enforced at the firewall rule level (if `FIREWALL_ENABLED=true`)
- Secure, encrypted channels maintained for authorized communication
- Segment manager tracks membership; manual release available via dashboard

### 9. Data Loss Prevention (DLP)
- **Content inspection** — scans payloads for PII, credentials, credit card numbers
- **Entropy analysis** — detects encrypted or compressed data exfiltration
- **Leak prevention** — automatically blocks flows with detected sensitive data
- All DLP events are logged and surfaced on the dashboard

### 10. DNS Security
- Monitors DNS query patterns for tunneling, DGA domains, and C2 beacons
- Blocks known malicious domains in real-time
- Surfaces DNS threat feed on a dedicated dashboard panel

### 11. Threat Intelligence Enrichment
- Integrates with **VirusTotal API** to check reputation of source/destination IPs
- Enriches each alert with VT malicious/suspicious/harmless scores
- Caches results in Redis to stay within API rate limits

### 12. SIEM Integration
- Forwards alerts to **Elasticsearch** for long-term storage and analysis
- Supports full-text search across alert history
- SIEM statistics (total indexed, index size) available via API

### 13. Geographic Attack Mapping
- Resolves attacker IPs to latitude/longitude using **GeoLite2** database
- Real-time attack map visualization using `react-leaflet` and `three.js`
- Country-level threat statistics and top attacker rankings

### 14. Automated Incident Response
- Automatically blocks IPs exceeding the threat threshold
- Generates structured incident reports stored in Redis
- Optionally triggers **email (SendGrid)** and **SMS (Twilio)** alerts
- Block/unblock events are fully traceable via API

### 15. Compliance Monitoring
- **PCI-DSS** — Payment Card Industry Data Security Standard auditing
- **GDPR** — General Data Protection Regulation compliance checks
- **HIPAA** — Health Insurance Portability and Accountability Act monitoring
- **ISO 27001** — Information Security Management System controls
- Compliance reports available on-demand with violation summaries and remediation guidance

### 16. Blockchain Audit Trail
- All security events are recorded to an immutable blockchain-inspired linked-hash chain in Redis
- Each audit block contains: event type, data hash, timestamp, previous block hash
- Tamper-evident: integrity verification detects any post-hoc modification
- Audit history accessible via the compliance dashboard

### 17. SOC Reporting
- Generate **CSV** and **PDF** daily threat intelligence reports
- PDF reports include executive summary tables, incident logs, and NETCORE branding
- Downloadable directly from the dashboard's Report button

---

## 🏗️ System Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                         NETCORE v3.0.0                                 │
│                                                                        │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────────────┐ │
│  │ Packet       │───▶│ Apache Kafka │───▶│ Feature Consumer         │ │
│  │ Capture      │    │ (raw-packets │    │ (flow-features topic)    │ │
│  │ (Scapy)      │    │  topic)      │    └────────────┬─────────────┘ │
│  └──────────────┘    └──────────────┘                 │               │
│                                                        ▼               │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │                    Detection Pipeline                             │ │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │ │
│  │  │ Ensemble ML  │  │ Deep Learning│  │ GAN Zero-Day         │   │ │
│  │  │ RF+XGB+IsoF  │  │ LSTM + CNN   │  │ Detector (AnoGAN)    │   │ │
│  │  └──────┬───────┘  └──────┬───────┘  └──────────┬───────────┘   │ │
│  │         └─────────────────┴──────────────────────┘               │ │
│  │                           │ Fused Score                           │ │
│  └───────────────────────────┼───────────────────────────────────────┘ │
│                              ▼                                         │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │                    Enrichment & Response                          │ │
│  │  MITRE ATT&CK  │  Threat Intel  │  Geo Mapper  │  Incident Resp  │ │
│  │  UEBA Engine   │  DLP Engine    │  DNS Security│  SIEM / Elastic  │ │
│  └───────────────────────────────────────────────────────────────────┘ │
│                              │                                         │
│                              ▼                                         │
│  ┌────────────────────────┐  ┌────────────────────────────────────────┐│
│  │  Redis (State Store)   │  │  FastAPI Backend  :8000                ││
│  │  Alerts, Flows, Stats  │  │  WebSocket for real-time push          ││
│  │  Compliance, Audit     │  └──────────────────┬─────────────────────┘│
│  └────────────────────────┘                     │                      │
│                                                  ▼                     │
│                         ┌──────────────────────────────┐              │
│                         │  React Dashboard  :3000       │              │
│                         │  (MUI + Recharts + Three.js) │              │
│                         └──────────────────────────────┘              │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 🔧 Technology Stack

### Backend
| Component | Technology | Purpose |
|---|---|---|
| API Framework | FastAPI 0.115 | REST API + WebSocket server |
| ASGI Server | Uvicorn 0.34 | High-performance async runtime |
| Packet Capture | Scapy 2.6.1 | Live packet sniffing & parsing |
| Message Broker | Apache Kafka | Distributed packet & feature streaming |
| Cache / State | Redis 7.x | Real-time data store for all state |
| ML Framework | Scikit-learn 1.6, XGBoost 2.1 | Ensemble anomaly detection |
| Deep Learning | TensorFlow 2.x / Keras | LSTM, CNN, GAN models |
| PDF Reports | ReportLab 4.3 | Generated PDF threat reports |
| Geo-IP | MaxMind GeoLite2 | IP-to-location resolution |
| Notifications | SendGrid, Twilio | Email and SMS alert delivery |
| SIEM | Elasticsearch | Long-term alert indexing |

### Frontend
| Component | Technology | Purpose |
|---|---|---|
| UI Framework | React 18.2 | Component-based dashboard |
| UI Library | Material-UI 5.14 | Consistent, modern component library |
| Charts | Recharts 2.10 | Alert trends, protocol distribution |
| Map | react-leaflet, react-simple-maps | Geographic attack visualization |
| 3D Globe | Three.js + @react-three/fiber | 3D attack globe view |
| HTTP Client | Axios 1.6 | REST API communication |
| Real-time | socket.io-client + native WebSocket | Live alert push |

### Infrastructure
| Component | Technology |
|---|---|
| Containerization | Docker + Docker Compose |
| Message Broker | Apache Kafka + Zookeeper |
| Cache | Redis with persistence |
| Environment Config | python-dotenv |

---

## 📁 Project Structure

```
NetworkTrafficAnalyzer/
├── app/                                # Core Python backend
│   ├── main.py                         # FastAPI app, all API endpoints
│   ├── packet_capture.py               # Scapy live packet capture + TLS parsing
│   ├── feature_extractor.py            # Flow-level statistical feature computation
│   ├── detector.py                     # Ensemble ML detector (RF + XGBoost + IsoForest)
│   ├── deep_detector.py                # LSTM + CNN deep learning detector
│   ├── gan_detector.py                 # GAN-based zero-day detector (AnoGAN)
│   ├── redis_client.py                 # Redis data access layer
│   ├── kafka_producer.py               # Kafka packet producer
│   ├── kafka_feature_consumer.py       # Kafka feature extraction consumer
│   ├── kafka_detection_consumer.py     # Kafka detection + alert consumer
│   ├── redis_feature_consumer.py       # Redis-based feature consumer (no Kafka)
│   ├── alert_notifier.py               # Email/SMS alert dispatch
│   ├── geo_mapper.py                   # GeoLite2 IP geolocation
│   ├── incident_response.py            # Automated IP blocking & incident logging
│   ├── siem_integration.py             # Elasticsearch SIEM connector
│   ├── threat_intel.py                 # VirusTotal API integration
│   ├── tls_analyzer.py                 # TLS/SSL handshake metadata extraction
│   ├── tf_loader.py                    # TensorFlow model loader utility
│   │
│   ├── phase2/                         # MITRE ATT&CK & UEBA
│   │   ├── mitre_mapper.py             # Maps alerts to MITRE Techniques & Tactics
│   │   ├── kill_chain.py               # Kill chain phase tracker
│   │   ├── ioc_manager.py              # Indicator of Compromise manager
│   │   ├── ueba_engine.py              # User & Entity Behavior Analytics
│   │   ├── user_baseline.py            # Per-user behavioral baseline profiler
│   │   ├── anomaly_scorer.py           # UEBA anomaly scoring
│   │   └── peer_group.py               # Peer group behavioral analysis
│   │
│   ├── compliance/                     # Regulatory compliance checks
│   │   ├── compliance_engine.py        # Main orchestrator for all compliance checks
│   │   ├── blockchain_audit.py         # Blockchain-style immutable audit trail
│   │   ├── critical_assets.py          # Critical asset registry & auto-discovery
│   │   ├── pci_dss.py                  # PCI-DSS compliance checker
│   │   ├── gdpr.py                     # GDPR compliance checker
│   │   ├── hipaa.py                    # HIPAA compliance checker
│   │   └── iso27001.py                 # ISO 27001 compliance checker
│   │
│   ├── zero_trust/                     # Zero-Trust architecture
│   │   ├── device_fingerprint.py       # Device OS/MAC/DHCP fingerprinting
│   │   ├── dhcp_fingerprint.py         # DHCP-based device identification
│   │   ├── policy_engine.py            # Zero-trust policy enforcement
│   │   └── trust_scorer.py             # Continuous IP trust scoring
│   │
│   ├── micro_segmentation/             # Network micro-segmentation
│   │   ├── segment_manager.py          # Network segment management
│   │   ├── quarantine.py               # Device quarantine & isolation
│   │   └── secure_channel.py           # Secure inter-segment communication
│   │
│   ├── dlp/                            # Data Loss Prevention
│   │   ├── content_inspector.py        # Payload PII/credential detection
│   │   ├── entropy_analyzer.py         # Encrypted exfiltration detection
│   │   └── leak_prevention.py          # DLP policy enforcement
│   │
│   ├── security/                       # Protocol-specific security
│   │   └── dns_security.py             # DNS threat detection & blocking
│   │
│   ├── integration/
│   │   └── phase1_integration.py       # Phase 1 feature integration layer
│   │
│   └── api/                            # API route modules
│       ├── mitre_api.py                # MITRE ATT&CK API router
│       ├── ueba_api.py                 # UEBA API router
│       └── compliance_api.py           # Compliance API router
│
├── dashboard/                          # React frontend (SOC Dashboard)
│   ├── src/
│   │   ├── App.js                      # React application root, routing
│   │   └── components/                 # Individual dashboard panels
│   │       ├── AlertFeed.js            # Real-time alert stream widget
│   │       ├── AttackMap.js            # 2D Leaflet geographic attack map
│   │       ├── AttackMap3D.js          # 3D Three.js globe attack view
│   │       ├── CryptoMonitor.js        # TLS/crypto traffic monitor
│   │       ├── DNSDashboard.js         # DNS threat panel
│   │       ├── MITREMatrix.js          # MITRE ATT&CK interactive matrix
│   │       ├── ReportButton.js         # CSV/PDF report downloader
│   │       ├── Sidebar.js              # Navigation sidebar
│   │       ├── SystemArchitecture.js   # System status display
│   │       └── compliance/
│   │           └── ComplianceDashboard.js  # Compliance dashboard panel
│   └── package.json
│
├── config/
│   └── critical_assets.json            # Critical asset definitions
│
├── models/                             # Trained ML models (auto-generated)
│   ├── ensemble_detector.joblib        # Serialized ensemble model
│   ├── lstm_model.h5                   # Trained LSTM model
│   ├── generator_final.keras           # GAN generator
│   ├── discriminator_final.keras       # GAN discriminator
│   └── gan_scaler_final.joblib         # GAN feature scaler
│
├── docker-compose.yml                  # Kafka + Zookeeper + Redis services
├── run_pipeline.py                     # Start full pipeline (Redis mode)
├── run_kafka_pipeline.py               # Start full pipeline (Kafka mode)
├── run_redis_pipeline.py               # Start Redis-based pipeline only
├── generate_fake_traffic.py            # Traffic simulation for testing
├── demo_all_features.py                # Live feature demo script
├── requirements.txt                    # Core Python dependencies
├── requirements-complete.txt           # Full dependency list
└── .env                                # Environment configuration (not committed)
```

---

## ⚙️ How It Works

### Pipeline Overview

```
[Network Interface]
       │
       ▼ (Scapy sniff)
[PacketCapture] → raw packet dict → [Kafka: raw-packets topic]
                                           │
                                           ▼
                               [FeatureExtractor (Consumer)]
                               → Aggregates flows by src/dst/proto
                               → Computes 12 statistical features
                               → Publishes to [Kafka: flow-features topic]
                                           │
                                           ▼
                               [DetectionConsumer]
                               → Ensemble ML prediction
                               → Deep Learning (LSTM/CNN) fusion
                               → GAN zero-day scoring
                               → MITRE ATT&CK mapping
                               → Threat intel enrichment
                               → Geo-IP resolution
                               → Incident response trigger
                               → Store alert in Redis
                               → Push via WebSocket to Dashboard
```

### Flow Feature Extraction

Each network flow is characterized by **12 statistical features**:

| Feature | Description |
|---|---|
| `flow_duration` | Total duration of the flow (seconds) |
| `packet_count` | Number of packets in the flow |
| `byte_count` | Total bytes transferred |
| `bytes_per_sec` | Average throughput (bytes/sec) |
| `packets_per_sec` | Average packet rate |
| `avg_packet_size` | Mean packet length |
| `std_packet_size` | Standard deviation of packet lengths |
| `min_packet_size` | Smallest packet in flow |
| `max_packet_size` | Largest packet in flow |
| `avg_iat` | Mean inter-arrival time between packets |
| `std_iat` | Standard deviation of inter-arrival times |
| `total_iat` | Total inter-arrival time |

### Threat Level Classification

| Score Range | Threat Level | Action |
|---|---|---|
| > 0.8 | 🔴 HIGH | Auto-block + full incident report |
| 0.5 – 0.8 | 🟡 MEDIUM | Alert + SIEM log |
| < 0.5 | 🟢 LOW | Log only |

---

## 🤖 Machine Learning & AI Modules

### Ensemble Detector (`app/detector.py`)

Trains three models simultaneously and combines them via an `EnsemblePredictor`:

1. **Random Forest** (100 estimators, max_depth=10) — robust baseline
2. **XGBoost** (100 estimators, depth=6, lr=0.1) — high precision
3. **Isolation Forest** (contamination=0.2) — catches novel anomalies

The ensemble uses **majority voting** on binary predictions and **probability averaging** for anomaly scores. Model agreement (std deviation of votes) quantifies detection confidence.

### GAN Detector (`app/gan_detector.py`)

Implements the **AnoGAN** approach:
- **Generator**: 3-layer dense network (input: 100-dim noise → output: 12 features)
- **Discriminator**: 4-layer dense network with Dropout (input: 12 features → output: normality probability)
- Training: Discriminator is trained twice per epoch for stability
- Detection: Any flow scoring below the normality threshold is flagged as zero-day

### Deep Learning Detector (`app/deep_detector.py`)

- **LSTM**: Processes sequences of flow features to capture temporal attack signatures
- **CNN**: Applies local pattern matching across feature sequences
- Both produce anomaly scores that are fused with the ensemble score

---

## 🔒 Security Modules

### MITRE ATT&CK Mapping (`app/phase2/mitre_mapper.py`)

Maps each alert to a structured MITRE context. Supported technique IDs include:

| Alert Type | Technique ID | Technique Name | Tactic |
|---|---|---|---|
| Brute force | T1110 | Brute Force | TA0006 Credential Access |
| Port scan | T1046 | Network Service Scanning | TA0007 Discovery |
| Data exfiltration | T1048 | Exfiltration Over Alternative Protocol | TA0010 Exfiltration |
| DNS tunneling | T1572 | Protocol Tunneling | TA0010 Exfiltration |
| C2 beacon | T1071 | Application Layer Protocol | TA0011 C&C |
| SQL injection | T1190 | Exploit Public-Facing Application | TA0001 Initial Access |
| Lateral movement | T1021 | Remote Services | TA0008 Lateral Movement |
| Credential dump | T1003 | Credential Dumping | TA0006 Credential Access |

### Zero-Trust Engine (`app/zero_trust/`)

- `device_fingerprint.py` — Identifies device OS and type from packet fingerprints
- `dhcp_fingerprint.py` — Fingerprints via DHCP options (OS, vendor class)
- `trust_scorer.py` — Continuous 0–100 trust score, decays under anomalous behavior
- `policy_engine.py` — Access decisions: allow / limit / block based on trust + risk

### DLP Engine (`app/dlp/`)

- `content_inspector.py` — Regex-based scanning for SSN, credit card, email, passwords
- `entropy_analyzer.py` — Shannon entropy analysis to detect encrypted exfiltration
- `leak_prevention.py` — Records and optionally blocks flows with sensitive data

---

## 📋 Compliance & Auditing

### Supported Frameworks

| Framework | Scope | Key Checks |
|---|---|---|
| **PCI-DSS** | Payment data | Network segmentation, encryption, access control |
| **GDPR** | EU personal data | Data minimization, consent, breach notification |
| **HIPAA** | Healthcare data | PHI protection, audit logging, access controls |
| **ISO 27001** | ISMS | Risk assessment, asset management, incident mgmt |

### Blockchain Audit Trail (`app/compliance/blockchain_audit.py`)

- Each security event generates a block: `{event_type, data, timestamp, hash, prev_hash}`
- SHA-256 hash chain ensures immutability
- `verify_integrity()` detects any tampering in the chain
- Stored in Redis with a 100-block sliding window per audit list

---

## 📊 Dashboard & API

### React Dashboard Panels

| Panel | Description |
|---|---|
| **Alert Feed** | Real-time scrolling alert stream with severity, IPs, and MITRE tags |
| **Flow Summary** | Total/normal/anomalous flow counts, threat level distribution |
| **Attack Map (2D)** | Leaflet world map with attacker geo-pins |
| **Attack Globe (3D)** | Three.js 3D globe with animated attack arcs |
| **MITRE Matrix** | Interactive heatmap of detected tactics/techniques |
| **UEBA Dashboard** | Risk-ranked user/entity behavior anomalies |
| **DNS Threats** | DNS query anomalies, blocked domains |
| **Compliance** | PCI-DSS/GDPR/HIPAA/ISO27001 status gauges |
| **GAN Zero-Day** | Real-time zero-day alert feed & model stats |
| **Threat Intel** | VirusTotal-enriched IP reputation table |
| **Blocked IPs** | Firewall block list with geo-country tagging |
| **Reports** | Download SOC daily report (CSV or PDF) |

### FastAPI Backend (`app/main.py`)

**Base URL:** `http://localhost:8000`

- Interactive API docs: `http://localhost:8000/docs`
- WebSocket endpoint: `ws://localhost:8000/ws` (real-time alert push)

---

## 🚀 Getting Started

### Prerequisites

- **Python** 3.10+
- **Node.js** 18+ and npm
- **Docker** & Docker Compose
- **Git**
- **Npcap** (Windows) or **libpcap** (Linux/Mac) for live packet capture
- A network interface with Admin/root permissions for sniffing

### 1. Clone the Repository

```bash
git clone https://github.com/Shagunkh/NETCORE.git
cd NETCORE
```

### 2. Set Up Python Environment

```bash
# Create and activate virtual environment
python -m venv venv

# Windows
venv\Scripts\activate

# Linux / macOS
source venv/bin/activate

# Install dependencies
pip install -r requirements-complete.txt

# TensorFlow (for deep learning & GAN)
pip install tensorflow

# Windows-specific (for packet capture)
pip install pywin32
```

### 3. Start Infrastructure (Kafka + Redis)

```bash
docker-compose up -d
```

This starts:
- **Zookeeper** on port `2181`
- **Kafka** on port `9092` (topics: `raw-packets`, `flow-features`, `alerts`)
- **Redis** on port `6379` (with persistence)

### 4. Configure Environment Variables

Create a `.env` file in the project root:

```env
# Email alerts (optional)
EMAIL_ENABLED=false
SENDGRID_API_KEY=your_sendgrid_key
ALERT_EMAIL=alerts@yourdomain.com

# SMS alerts (optional)
SMS_ENABLED=false
TWILIO_ACCOUNT_SID=your_twilio_sid
TWILIO_AUTH_TOKEN=your_twilio_token
TWILIO_PHONE=+1234567890
ALERT_PHONE=+0987654321

# Threat Intelligence (optional)
VIRUSTOTAL_API_KEY=your_vt_api_key

# SIEM / Elasticsearch (optional)
ELASTICSEARCH_ENABLED=false
ELASTICSEARCH_HOST=localhost

# Automated Response
AUTO_BLOCK_THRESHOLD=50
FIREWALL_ENABLED=false

# Redis
REDIS_HOST=localhost
REDIS_PORT=6379
```

### 5. Install Dashboard Dependencies

```bash
cd dashboard
npm install
```

---

## ▶️ Running the System

### Option A — Redis Pipeline (No Kafka, Simpler Setup)

```bash
# Terminal 1: Start the API server
python -m uvicorn app.main:app --reload --port 8000

# Terminal 2: Start the Redis-based detection pipeline
python run_redis_pipeline.py
```

### Option B — Full Kafka Pipeline

```bash
# Terminal 1: Start the API server
python -m uvicorn app.main:app --reload --port 8000

# Terminal 2: Start the Kafka packet producer
python run_kafka_pipeline.py

# Terminal 3: Start the feature consumer
python -m app.kafka_feature_consumer

# Terminal 4: Start the detection consumer
python -m app.kafka_detection_consumer
```

### Start the Dashboard

```bash
cd dashboard
npm start
# Opens at http://localhost:3000
```

### Generate Test Traffic (Optional)

```bash
# Simulate mixed normal and attack traffic
python generate_fake_traffic.py

# Full feature demo
python demo_all_features.py
```

---

## ⚙️ Configuration

### Auto-Blocking

Set `AUTO_BLOCK_THRESHOLD` in `.env` to the number of high-threat alerts from a single IP before auto-blocking it. Default is `50`.

### Firewall Integration

Set `FIREWALL_ENABLED=true` to enable real firewall rule creation via OS-level commands (requires Admin/root).

### GAN Training

The GAN requires pre-training before zero-day detection is active:

```bash
python -c "from app.gan_detector import GANDetector; g = GANDetector(); g.train(epochs=2000)"
```

### Compliance Asset Config

Edit `config/critical_assets.json` to define your network's critical assets for PCI-DSS/HIPAA scope:

```json
{
  "assets": [
    { "ip": "10.0.0.1", "type": "payment_terminal", "description": "POS System" },
    { "ip": "10.0.0.2", "type": "database", "description": "Customer DB" }
  ]
}
```

---

## 📡 API Reference

### Core Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | System info & feature list |
| `GET` | `/api/alerts/recent` | Last N alerts |
| `GET` | `/api/alerts/history` | Hourly alert trend (24h) |
| `GET` | `/api/flows/summary` | Flow count by threat level |
| `GET` | `/api/system/status` | Kafka, Redis, model health |
| `GET` | `/api/blocked-ips` | Current IP block list |
| `POST` | `/api/unblock-ip/{ip}` | Remove IP from block list |
| `GET` | `/api/top/ips` | Top threatening IPs |
| `GET` | `/api/protocol/distribution` | TCP/UDP/ICMP breakdown |
| `GET` | `/api/threat/trends` | Daily threat trends (7d) |
| `GET` | `/api/reports/daily?format=csv` | Download CSV report |
| `GET` | `/api/reports/daily?format=pdf` | Download PDF SOC report |

### Threat Intelligence

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/threat-intel/summary` | VT reputation summary |
| `GET` | `/api/threat-intel/check/{ip}` | Check specific IP in VT |
| `GET` | `/api/threat-intel/enrichedi` | All enriched IPs from Redis |

### Geographic

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/geo/attack-map` | Lat/long attack points |
| `GET` | `/api/geo/country-stats` | Attacks by country |
| `GET` | `/api/geo/locate/{ip}` | Geolocate specific IP |

### MITRE ATT&CK

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/mitre/techniques` | Detected technique stats |
| `GET` | `/api/mitre/matrix` | Full tactic/technique matrix |
| `GET` | `/api/mitre/kill-chain` | Kill chain progression |

### GAN / Zero-Day

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/gan/stats` | GAN detection rate & accuracy |
| `GET` | `/api/gan/zero-day-alerts` | Recent zero-day alerts |
| `POST` | `/api/gan/generate-test` | Generate synthetic zero-days |

### Compliance

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/compliance/status` | Overall compliance status |
| `GET` | `/api/compliance/report` | Full compliance report |
| `GET` | `/api/compliance/blockchain` | Blockchain audit chain |

### Zero-Trust & DLP

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/phase1/status` | Zero-trust system status |
| `GET` | `/api/phase1/quarantined` | List quarantined devices |
| `GET` | `/api/phase1/dlp-blocks` | DLP block events |
| `GET` | `/api/phase1/trust/{ip}` | Trust score for an IP |
| `POST` | `/api/phase1/unquarantine/{ip}` | Release quarantined device |

### DNS Security

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/dns/stats` | DNS query/threat stats |
| `GET` | `/api/dns/recent-threats` | Recent DNS threats |
| `GET` | `/api/dns/blocked-domains` | Blocked domain list |

---

## 🧪 Testing

### Unit Tests

```bash
# Test MITRE ATT&CK data loading
python test_mitre_data.py

# Test compliance and Redis pipeline
python check_redis_compliance.py

# Check API routes
python check_routes.py
```

### Simulate Traffic

```bash
# Generate simulated traffic (legitimate + attack)
python generate_fake_traffic.py
```

### Demo All Features

```bash
# End-to-end feature demonstration
python demo_all_features.py
```

---

## 📄 License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

## 👤 Author

**Shagun Khandelwal**
- GitHub: [@Shagunkh](https://github.com/Shagunkh)
- Repository: [NETCORE](https://github.com/Shagunkh/NETCORE)

---

> *NETCORE is designed for research and educational purposes. Always ensure you have appropriate authorization before capturing network traffic in any environment.*
