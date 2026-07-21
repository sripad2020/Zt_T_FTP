<div align="center">

# 🛡️ ZTSFTP
### Zero Trust Peer-to-Peer Secure SFTP Platform

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Security](https://img.shields.io/badge/Security-Zero%20Trust-00d4ff?style=for-the-badge&logo=shield&logoColor=white)](https://github.com)
[![TLS](https://img.shields.io/badge/TLS-1.3%20%2B%20mTLS-7b2dff?style=for-the-badge&logo=letsencrypt&logoColor=white)](https://github.com)
[![License](https://img.shields.io/badge/License-MIT-00ffcc?style=for-the-badge)](LICENSE)
[![Encryption](https://img.shields.io/badge/Encryption-AES--256--GCM-red?style=for-the-badge&logo=gnuprivacyguard&logoColor=white)](https://github.com)
[![Async](https://img.shields.io/badge/Async-asyncio%20%2B%20asyncssh-orange?style=for-the-badge&logo=python&logoColor=white)](https://github.com)

*A hardened, production-grade file transfer platform built on Zero Trust principles — every connection is untrusted by default, every file is inspected before it moves.*

---

</div>

## 📋 Table of Contents

- [Overview](#-overview)
- [Core Philosophy](#-core-philosophy)
- [Architecture](#-architecture)
- [Security Layers](#-security-layers)
- [10-Stage File Analysis Pipeline](#-10-stage-file-analysis-pipeline)
- [Module Reference](#-module-reference)
- [Quick Start](#-quick-start)
- [Configuration](#-configuration)
- [CLI Reference](#-cli-reference)
- [Metrics & Monitoring](#-metrics--monitoring)
- [Advanced Features](#-advanced-features)
- [Project Structure](#-project-structure)
- [Threat Model](#-threat-model)

---

## 🔭 Overview

**ZTSFTP** is a peer-to-peer encrypted file transfer platform built from first principles around the **NIST Zero Trust Architecture** (SP 800-207). Unlike traditional SFTP servers that trust a connection once authenticated, ZTSFTP re-validates every heartbeat, every file, and every packet using a multi-layered trust model.

It is designed for environments where:
- Transferring sensitive files across untrusted or semi-trusted networks
- Every device must prove its identity cryptographically — **no implicit trust**
- Files must be inspected for malware, DLP violations, and integrity tampering *before* they land
- Full audit trails are required for compliance (SOC2, ISO 27001, HIPAA)

### Key Differentiators vs. Standard SFTP

| Feature | Standard SFTP | ZTSFTP |
|---|---|---|
| Authentication | Password / Key | mTLS + Device Trust + NTS |
| File Inspection | None | 10-Stage pipeline (malware, DLP, entropy, archive bomb...) |
| Session Continuity | Trust-once | Heartbeat re-validation every 30s |
| Network Model | Server/Client | True Peer-to-Peer |
| Audit Logging | OS syslog | Structured JSON audit events per operation |
| Revocation | Manual | Automated (cert expiry, NTS violation, heartbeat failure) |
| Replay Attacks | None | 30-second timestamp + nonce window |

---

## 🧠 Core Philosophy

ZTSFTP is built on five Zero Trust axioms:

```
1. NEVER TRUST, ALWAYS VERIFY   — every peer proves identity on every request
2. ASSUME BREACH                — files are treated as hostile until inspected
3. LEAST PRIVILEGE              — CIDR allowlists, trusted peer ID lists, session TTLs
4. CONTINUOUS VALIDATION        — heartbeat NTS re-signing every 30 seconds
5. EXPLICIT AUTHORIZATION       — policy engine gates every file operation
```

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        ZTSFTP PEER NODE                         │
│                                                                   │
│  ┌─────────────────────┐    ┌─────────────────────────────────┐  │
│  │   HTTPS Gateway     │    │       SFTP Engine (asyncssh)    │  │
│  │   (aiohttp + mTLS)  │    │       Port 2222 / Ed25519       │  │
│  │                     │    │                                  │  │
│  │  /api/v1/handshake  │    │   ZTSFTPServer                  │  │
│  │  /api/v1/heartbeat  │    │   ZTSFTPServerWrapper           │  │
│  └────────┬────────────┘    └────────────┬────────────────────┘  │
│           │                              │                         │
│           ▼                              ▼                         │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │              ORCHESTRATION LAYER                            │  │
│  │  SessionManager │ TransferOrchestrator │ RecoveryManager   │  │
│  │  HeartbeatEngine (NTS-signed, 30s interval)               │  │
│  └────────────────────────┬───────────────────────────────────┘  │
│                            │                                       │
│           ┌────────────────┼──────────────────────┐               │
│           ▼                ▼                      ▼               │
│  ┌─────────────┐  ┌─────────────────┐  ┌─────────────────────┐  │
│  │   Security  │  │ File Analysis   │  │    Monitoring        │  │
│  │   Layer     │  │ Gateway         │  │    Service           │  │
│  │             │  │ (10 Stages)     │  │    (Prometheus)      │  │
│  │ PolicyEngine│  │                 │  │                      │  │
│  │ DeviceTrust │  │ Malware · DLP   │  │ Metrics · Audit Log  │  │
│  │ NetworkTrust│  │ Sandbox · YARA  │  │ Structured Events    │  │
│  └─────────────┘  └─────────────────┘  └─────────────────────┘  │
│                                                                   │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │                      CRYPTO LAYER                          │  │
│  │   CertificateManager (X.509 CA + peer certs, mTLS)        │  │
│  │   SSHManager (Ed25519 host key + peer key pairs)          │  │
│  │   AES-256-GCM · SHA-512 · HMAC-SHA-512 · TLS 1.3         │  │
│  └────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              │ mTLS + NTS + Device Trust
                              │ Ed25519 SSH + SFTP
                              ▼
                    [Remote ZTSFTP Peer Node]
```

---

## 🔐 Security Layers

ZTSFTP enforces a **4-layer trust stack**. Every layer must pass for a connection or transfer to succeed.

### Layer 1 — Mutual TLS (mTLS)
- Self-hosted X.509 Certificate Authority generates per-peer certificates
- `ssl.CERT_REQUIRED` — the client *must* present a valid cert signed by our CA
- Certificate pinning enabled by default (`cert_pinning_enabled: true`)
- TLS 1.3 exclusively — no fallback to older versions

### Layer 2 — Device Trust
```python
# DeviceTrustManager collects a hardware identity fingerprint:
{
  "device_uuid": "<MAC-derived UUID>",
  "hostname":    "workstation-42",
  "os":          "Linux",
  "os_release":  "6.8.0",
  "architecture":"x86_64"
}
```
The remote peer must present a valid device identity on every handshake. Policy can enforce allowed OS versions, approved hostnames, or architecture allowlists.

### Layer 3 — Network Trust Signature (NTS)
Every request (handshake and heartbeat) carries a cryptographically signed header:

```
X-ZTSFTP-Signature:  <HMAC-SHA-512 signature (base64)>
X-ZTSFTP-Trust-Data: { session_id, source, dest, nonce, timestamp, payload_hash }
```

Protections enforced by the `NetworkTrustEngine`:
- **Replay protection** — 30-second timestamp drift window + unique nonce
- **Destination binding** — signature includes the target peer ID; cannot be replayed to a different peer
- **Payload integrity** — optional hash of the JSON body is signed into the header
- **Constant-time comparison** — `hmac.compare_digest` prevents timing attacks

### Layer 4 — Policy Engine
The `PolicyEngine` is the final gatekeeper. It evaluates:

| Decision | Policy Controls |
|---|---|
| Peer connection | `require_mtls`, `require_device_trust`, `require_nts`, `trusted_peer_ids`, `allowed_cidrs` |
| File transfer | `banned_extensions`, `max_size_bytes`, `allowed_mime_types`, `max_risk_score` |
| Risk escalation | `approval_risk_score` → `RequireApproval` |
| Malware | → `Quarantine` |
| DLP | → configurable action (`Reject` / `Quarantine` / `RequireApproval`) |

Actions available: `Allow` · `Reject` · `Quarantine` · `Encrypt` · `RequireApproval` · `LogOnly`

---

## 🔬 10-Stage File Analysis Pipeline

Every file — incoming *and* outgoing — passes through the `FileAnalysisGateway` before it is accepted or transmitted.

```
 FILE IN
    │
    ▼
┌──────────────────────────────────────┐
│ Stage 1 · Metadata Validation        │  Extension allowlist · size limits · magic byte detection
│                                      │  Magic ↔ extension mismatch (+40 risk pts)
└──────────────────┬───────────────────┘
                   ▼
┌──────────────────────────────────────┐
│ Stage 2 · Integrity Validation       │  SHA-256 + SHA-512 computation
│                                      │  Hash comparison against sender manifest
└──────────────────┬───────────────────┘
                   ▼
┌──────────────────────────────────────┐
│ Stage 3 · Content Inspection         │  Embedded JavaScript · eval() · VBA macros
│                                      │  PDF active content · null-byte steganography
│                                      │  Shannon entropy (>7.5 → encrypted/packed payload)
└──────────────────┬───────────────────┘
                   ▼
┌──────────────────────────────────────┐
│ Stage 4 · Malware Detection          │  YARA rule scanning (pluggable .yar files)
│                                      │  10 built-in heuristic signatures:
│                                      │  mimikatz · meterpreter · encoded PowerShell
│                                      │  Registry persistence · BITS downloader · Certutil dropper
└──────────────────┬───────────────────┘
                   ▼
┌──────────────────────────────────────┐
│ Stage 5 · Archive Inspection         │  Recursive extraction: ZIP · TAR · GZIP
│                                      │  ZIP bomb detection (>10GB uncompressed)
│                                      │  Nested archive depth limit (max 5 levels)
│                                      │  Every extracted file re-enters Stage 1
└──────────────────┬───────────────────┘
                   ▼
┌──────────────────────────────────────┐
│ Stage 6 · Data Loss Prevention       │  12 built-in regex DLP patterns:
│                                      │  Credit cards · SSH private keys · AWS keys
│                                      │  Aadhaar · PAN · Passport · IBAN · API tokens
│                                      │  Email addresses · IPv4 ranges
└──────────────────┬───────────────────┘
                   ▼
┌──────────────────────────────────────┐
│ Stage 7 · Digital Signature Check    │  PDF: /Sig + /ByteRange verification
│                                      │  JAR: META-INF .SF + .RSA/.DSA/.EC presence
└──────────────────┬───────────────────┘
                   ▼
┌──────────────────────────────────────┐
│ Stage 8 · Reputation Analysis        │  SHA-256 hash lookup against:
│                                      │  · Known-safe DB (fast-pass, -20 risk pts)
│                                      │  · Known-malicious DB → immediate Quarantine
│                                      │  (Production: VirusTotal / NSRL integration)
└──────────────────┬───────────────────┘
                   ▼
┌──────────────────────────────────────┐
│ Stage 9 · Sandbox (Optional)         │  Static behavioral analysis via subprocess isolation
│                                      │  Python: AST-parse for dangerous API calls
│                                      │  (system · popen · exec · eval · Popen · spawn)
│                                      │  Production hook: Cuckoo Sandbox / Any.run API
└──────────────────┬───────────────────┘
                   ▼
┌──────────────────────────────────────┐
│ Stage 10 · Risk Scoring & Verdict    │  Aggregate all risk points from all stages
│                                      │  score < 50  → Allow
│                                      │  score ≥ 50  → RequireApproval
│                                      │  score ≥ 80  → Quarantine
│                                      │  malware     → Quarantine (override)
│                                      │  integrity ✗ → Reject (override)
└──────────────────┬───────────────────┘
                   ▼
            VERDICT RETURNED
```

---

## 📦 Module Reference

### `ztsftp/core/`

| File | Responsibility |
|---|---|
| `config.py` | `ConfigManager` — loads/saves `config.yaml`, provides `PeerConfig` dataclass with `NetworkConfig` and `EncryptionConfig` |

### `ztsftp/crypto/`

| File | Responsibility |
|---|---|
| `cert_manager.py` | Self-hosted X.509 CA: generates root CA, signs per-peer certificates, manages PEM key/cert lifecycle |
| `ssh_manager.py` | Ed25519 host key & peer key pair generation via `asyncssh`; authorized_keys management |

### `ztsftp/security/`

| File | Responsibility |
|---|---|
| `policy_engine.py` | Central trust arbiter — `evaluate_file()`, `evaluate_peer_connection()`, `evaluate_cidr()`. Configurable via YAML |
| `device_trust.py` | Hardware fingerprinting (MAC UUID, OS, hostname, architecture); peer identity validation |
| `network_trust.py` | NTS protocol: HMAC-SHA-512 signature generation & verification; replay and drift protection |

### `ztsftp/analysis/`

| File | Responsibility |
|---|---|
| `gateway.py` | 10-stage `FileAnalysisGateway`; YARA integration; DLP patterns; malware heuristics; archive recursion; risk scoring |

### `ztsftp/network/`

| File | Responsibility |
|---|---|
| `https_gateway.py` | `aiohttp`-based HTTPS server; mTLS handshake endpoint; device + NTS validation; heartbeat handler |
| `sftp_engine.py` | `asyncssh` SFTP server + client; custom `ZTSFTPServer` with path traversal protection; pre-send analysis |
| `routing.py` | Probes and selects the best available network path to a peer |

### `ztsftp/orchestrator/`

| File | Responsibility |
|---|---|
| `session.py` | `SessionManager` — full Zero Trust handshake sequencing; session token issuance |
| `transfer.py` | `TransferOrchestrator` — wires SessionManager + SFTPEngine for end-to-end `send_file_securely()` |
| `heartbeat.py` | `HeartbeatEngine` — async loop sending NTS-signed heartbeats every 30s; miss counting; failure callback |
| `recovery.py` | `RecoveryManager` — session revocation; `RevocationReason` enum; exponential-backoff re-auth |

### `ztsftp/monitoring/`

| File | Responsibility |
|---|---|
| `metrics.py` | Thread-safe `MonitoringService`; `MetricsSnapshot` dataclass; Prometheus text export; JSON snapshot |
| `logging.py` | Structured `AuditEngine` with session-tagged JSON events; file rotation |

### `ztsftp/cli/`

| File | Responsibility |
|---|---|
| `wizard.py` | Interactive setup wizard for first-time peer initialization |
| `generator.py` | `PackageGenerator` — bundles a distributable client installer package |

---

## 🚀 Quick Start

### Prerequisites

```bash
python -m pip install asyncssh aiohttp cryptography pyyaml
# Optional — for YARA scanning:
pip install yara-python
```

### 1. Initialize a New Peer (Interactive)

```bash
python -m ztsftp.main --wizard
```

This will:
- Prompt for peer ID, network settings, and policy preferences
- Generate a self-hosted CA and peer certificate
- Generate Ed25519 SSH host and peer key pairs
- Create `config.yaml` and all required directories

### 2. Auto-Initialize (Non-Interactive / CI)

```bash
python -m ztsftp.main --init
```

Uses sensible defaults and generates a random peer ID.

### 3. Start the Peer Gateway

```bash
python -m ztsftp.main --serve
```

Output:
```
=======================================================
  Zero Trust Peer: a3f2e1b7
  HTTPS Gateway  : 0.0.0.0:443 (mTLS)
  SFTP Engine    : port 2222
=======================================================

SFTP Engine listening on port 2222
HTTPS Gateway started on port 443
```

### 4. Send a File to a Remote Peer

```bash
python -m ztsftp.main --send "peer-b@192.168.1.20:443/local/report.pdf:uploads/report.pdf"
```

**Format:** `peer_id@host:https_port/local/path:remote/path`

What happens under the hood:
1. ✅ mTLS handshake with X.509 certificate validation
2. ✅ Device trust identity exchange
3. ✅ NTS signature verification
4. ✅ CIDR and trusted peer ID check via PolicyEngine
5. ✅ 10-stage file analysis on the local file (pre-send)
6. ✅ Ed25519 SSH + SFTP transfer
7. ✅ Remote peer runs 10-stage analysis on receipt
8. ✅ All events logged to structured JSON audit log

### 5. Check Peer Status & Metrics

```bash
python -m ztsftp.main --status
```

```
=======================================================
  Peer ID        : a3f2e1b7
  HTTPS Port     : 443
  Encryption     : AES-256-GCM
  Integrity      : SHA-512
  MAC            : HMAC-SHA-512
=======================================================

+============= ZTSFTP Metrics ==============+
  total_connections                   42
  active_sessions                      3
  failed_handshakes                    1
  transfers_completed                 38
  bytes_transferred              8421376
  heartbeats_sent                    187
  files_analyzed                      38
  dlp_triggers                         2
  malware_detections                   0
+============================================+
```

### 6. Generate a Distributable Client Package

```bash
python -m ztsftp.main --package
```

---

## ⚙️ Configuration

ZTSFTP is configured via `config.yaml`. All values can be overridden from the wizard or by editing directly.

```yaml
peer_id: a3f2e1b7

keys_dir:  .ztsftp/keys
certs_dir: .ztsftp/certs
logs_dir:  .ztsftp/logs
data_dir:  .ztsftp/data

network:
  internal_port: 443          # HTTPS gateway port
  external_port: 334          # NAT-traversal / external port
  default_lan_ip: "0.0.0.0"
  allowed_networks:           # CIDR allowlist (empty = allow all)
    - "10.0.0.0/8"
    - "192.168.0.0/16"
  trusted_peers:              # Peer IDs in trusted ring
    - "peer-b-id"
    - "peer-c-id"

encryption:
  tls_version:            "TLSv1.3"
  file_encryption:        "AES-256-GCM"
  integrity:              "SHA-512"
  message_authentication: "HMAC-SHA-512"

policy:
  file:
    max_size_bytes:      1073741824   # 1 GB
    max_risk_score:      80           # ≥ this → Quarantine
    approval_risk_score: 50           # ≥ this → RequireApproval
    sandbox_enabled:     false        # Enable subprocess sandbox
    yara_rules_dir:      "./yara"     # Path to custom .yar rule files
    banned_extensions:
      - ".exe"
      - ".ps1"
      - ".msi"
      - ".dll"
    dlp_action:      "Reject"
    malware_action:  "Quarantine"

  network:
    max_session_duration_seconds: 3600
    heartbeat_interval_seconds:   30
    heartbeat_max_misses:         3
    replay_window_seconds:        30

  auth:
    require_mtls:          true
    require_device_trust:  true
    require_nts:           true
    cert_pinning_enabled:  true
    session_token_ttl_seconds: 3600

  rules:   # Custom named rules (optional)
    - name: "block-night-hours"
      enabled: true
      priority: 10
      conditions:
        time_range: ["22:00", "06:00"]
      action: "Reject"
```

---

## 📊 Metrics & Monitoring

ZTSFTP exposes metrics in both **Prometheus text format** and **JSON snapshot** format.

### Tracked Metrics

| Category | Metrics |
|---|---|
| Connections | `total_connections`, `active_sessions`, `failed_handshakes`, `rejected_devices`, `nts_violations` |
| Transfers | `transfers_completed`, `transfers_failed`, `transfers_quarantined`, `bytes_transferred` |
| Heartbeat | `heartbeats_sent`, `heartbeats_missed`, `session_recoveries` |
| Analysis | `files_analyzed`, `files_rejected`, `dlp_triggers`, `malware_detections` |

### Prometheus Export

```python
from ztsftp.monitoring.metrics import monitoring
print(monitoring.to_prometheus())

# Output:
# HELP ztsftp_total_connections Zero Trust SFTP metric
# TYPE ztsftp_total_connections gauge
# ztsftp_total_connections 42
# ...
```

### Audit Log

Every security-relevant event is logged as a structured JSON entry:

```json
{
  "timestamp": "2026-07-21T17:30:00Z",
  "event":     "file_rejected_by_policy",
  "session_id":"sess-a1b2c3",
  "data": {
    "filename": "payload.exe",
    "verdict":  { "action": "Quarantine", "risk_score": 120, "malware_hits": ["Heuristic:Credential dumping tool"] }
  }
}
```

Audit events include: `peer_started`, `handshake_success`, `handshake_failed`, `ssh_auth_success`, `ssh_auth_failed`, `file_analysis_started`, `file_rejected_by_policy`, `session_revoked`, `heartbeat_miss`, `heartbeat_session_failure`, `recovery_attempt`, and more.

---

## 🧩 Advanced Features

### YARA Rule Integration

Drop `.yar` rule files into your `yara_rules_dir` and they are auto-loaded at startup:

```
./yara/
  ransomware.yar
  cryptominers.yar
  apt_indicators.yar
```

```python
# In config.yaml
policy:
  file:
    yara_rules_dir: "./yara"
```

### Custom Policy Rules

Add named, prioritized rules to the `rules:` section of your config:

```yaml
rules:
  - name: "block-large-office-docs"
    priority: 5
    conditions:
      mime_type: "application/vnd.openxmlformats-officedocument"
      min_size_bytes: 52428800   # 50 MB
    action: "RequireApproval"

  - name: "log-all-pdfs"
    priority: 50
    conditions:
      extension: ".pdf"
    action: "LogOnly"
```

### Session Revocation Reasons

The `RecoveryManager` categorizes session terminations for audit precision:

| Reason | Trigger |
|---|---|
| `HEARTBEAT_FAILURE` | 3 consecutive missed heartbeats |
| `CERT_EXPIRED` | mTLS certificate past validity |
| `NTS_VIOLATION` | HMAC signature verification failure |
| `DEVICE_TRUST_FAILURE` | Device identity rejected by policy |
| `POLICY_VIOLATION` | Custom policy rule triggered |
| `TRANSFER_INTEGRITY` | SHA-256 mismatch on received file |
| `MANUAL_REVOCATION` | Admin-initiated teardown |

On revocation, the manager attempts up to **3 re-authentication rounds** with **exponential backoff** (2s → 4s → 8s) before permanently terminating the session.

---

## 📁 Project Structure

```
httpe/
└── ztsftp/
    ├── main.py                    # Entry point — CLI dispatcher
    ├── __init__.py
    │
    ├── core/
    │   └── config.py              # ConfigManager, PeerConfig, NetworkConfig, EncryptionConfig
    │
    ├── crypto/
    │   ├── cert_manager.py        # X.509 CA + mTLS certificate lifecycle
    │   └── ssh_manager.py         # Ed25519 SSH host & peer key management
    │
    ├── security/
    │   ├── policy_engine.py       # Central policy evaluation (file, peer, network)
    │   ├── device_trust.py        # Hardware fingerprint identity management
    │   └── network_trust.py       # NTS: HMAC-SHA-512 signed request headers
    │
    ├── analysis/
    │   └── gateway.py             # 10-stage FileAnalysisGateway
    │
    ├── network/
    │   ├── https_gateway.py       # aiohttp HTTPS server with mTLS
    │   ├── sftp_engine.py         # asyncssh SFTP server + client
    │   └── routing.py             # Path probing and peer routing
    │
    ├── orchestrator/
    │   ├── session.py             # Zero Trust session lifecycle
    │   ├── transfer.py            # End-to-end transfer orchestration
    │   ├── heartbeat.py           # NTS-signed continuous heartbeat engine
    │   └── recovery.py            # Session revocation & recovery with backoff
    │
    ├── monitoring/
    │   ├── metrics.py             # Thread-safe metrics + Prometheus export
    │   └── logging.py             # Structured audit event engine
    │
    ├── cli/
    │   ├── wizard.py              # Interactive first-run setup wizard
    │   └── generator.py           # Client package generator
    │
    └── tests/                     # Test suite
```

---

## 🎯 Threat Model

ZTSFTP is explicitly designed to defend against the following attack classes:

| Attack | Defense |
|---|---|
| **Man-in-the-Middle (MitM)** | mTLS — both parties authenticate with X.509 certs from a shared CA |
| **Replay Attacks** | NTS timestamp window (30s) + unique per-request nonce |
| **Impersonation / Spoofing** | Device trust fingerprint + trusted peer ID allowlist |
| **Malware Delivery** | 10-stage analysis: YARA + heuristics + malicious hash lookup |
| **ZIP Bomb / Archive Bomb** | Stage 5: 10GB uncompressed limit + depth-5 recursion cap |
| **Data Exfiltration (DLP)** | Stage 6: 12 pattern classes (PII, credentials, secrets) |
| **Obfuscated Executables** | Stage 1: magic ↔ extension mismatch detection |
| **Encrypted Malware Payloads** | Stage 3: Shannon entropy analysis (>7.5 → high risk) |
| **Session Hijacking** | Continuous 30s NTS-signed heartbeat re-validation |
| **Persistent Connections After Compromise** | Automated revocation on heartbeat/cert/NTS failure |
| **Directory Traversal** | `os.path.normpath` + `lstrip('/')` on all SFTP paths |
| **Timing Attacks on HMAC** | `hmac.compare_digest` for constant-time comparison |

---

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">

**Built with a Zero Trust mindset — because in security, trust is a vulnerability.**

*ZTSFTP · Secure · Peer-to-Peer · Inspected · Audited*

</div>
