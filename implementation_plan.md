# Zero Trust Peer-to-Peer Secure SFTP Platform

This document outlines the architecture, phases, and technical details to build a production-grade, Zero Trust Peer-to-Peer Secure SFTP communication platform from scratch as a Python `.whl` application.

## User Review Required

> [!WARNING]
> This is a very large undertaking. Building all 10 stages of the **File Analysis Gateway** (including Sandbox and Malware detection) fully functioning from scratch is a massive scope. I propose we build the architectural framework and stub out some of the deeper file inspection stages (like YARA rule engines or full Sandboxes) initially, while prioritizing the core Zero Trust P2P communication, mutual TLS (mTLS), Network Trust Signatures (NTS), and SFTP engine. We can iterate on the deeper inspection later. Please let me know if you agree!

## Open Questions

> [!IMPORTANT]
> 1. **SFTP Implementation**: We need to implement the SFTP server/client in Python. I recommend using `asyncssh` as it's modern and async-friendly, or `paramiko`. Does `asyncssh` sound good?
> 2. **File Analysis Tools**: Do you have a preferred library or existing infrastructure for malware scanning/sandboxing, or should we just define the interface for these and mock them for now?
> 3. **Package Name**: I plan to name the package `ztsftp`. Does this work for you?

## Architecture & Modules

The platform will be highly modular and based on dependency injection. The top-level package `ztsftp` will contain:

*   **`ztsftp.core`**: Configuration Manager, Exceptions, Utilities.
*   **`ztsftp.crypto`**: Certificate Manager (mTLS), SSH Manager (Host Keys, Authorized Keys).
*   **`ztsftp.security`**: Policy Engine, Device Trust Manager, Network Trust Engine (NTS).
*   **`ztsftp.network`**: HTTPS Gateway, SFTP Engine, Routing Gateway.
*   **`ztsftp.analysis`**: File Analysis Gateway (10 stages).
*   **`ztsftp.orchestrator`**: Session Manager, Transfer Orchestrator, Heartbeat Engine.
*   **`ztsftp.monitoring`**: Logging Service, Monitoring Service, Audit Engine.
*   **`ztsftp.cli`**: Client Generator, Setup Wizard.

## Proposed Changes

We will develop this incrementally across multiple phases to ensure correctness and testability.

### Phase 1: Core Foundation & Initialization
#### [NEW] `ztsftp/core/config.py`
YAML-based Configuration Manager defining all policies.
#### [NEW] `ztsftp/cli/wizard.py`
Secure configuration wizard to define network, encryption, and peer setup.
#### [NEW] `ztsftp/monitoring/logging.py`
Structured Logging and Audit Engine.

### Phase 2: Identity & Crypto (Zero Trust Baseline)
#### [NEW] `ztsftp/crypto/cert_manager.py`
Root CA generation, Peer certificate generation, mutual TLS configurations.
#### [NEW] `ztsftp/crypto/ssh_manager.py`
SSH Host Key and Peer Key Pair generation.
#### [NEW] `ztsftp/security/device_trust.py`
Device Trust Manager to collect hardware fingerprints.

### Phase 3: The Network Trust Engine & Gateways
#### [NEW] `ztsftp/security/network_trust.py`
Implements the Network Trust Signature (NTS) protocol using HMAC and timestamp validation.
#### [NEW] `ztsftp/network/https_gateway.py`
Asyncio-based HTTPS listener enforcing mTLS and device trust.

### Phase 4: SFTP & Orchestration
#### [NEW] `ztsftp/network/sftp_engine.py`
The actual SFTP server and client implementation using `asyncssh`.
#### [NEW] `ztsftp/orchestrator/session.py`
Manages the end-to-end P2P session flow (mTLS -> SSH -> SFTP).
#### [NEW] `ztsftp/orchestrator/transfer.py`
Transfer orchestrator invoking file analysis before and after transfer.

### Phase 5: File Analysis Gateway
#### [NEW] `ztsftp/analysis/gateway.py`
The orchestration engine for the 10 stages of file inspection (Metadata, Integrity, Content, Malware, Archive, DLP, Signatures, Reputation, Sandbox, Risk Scoring).

### Phase 6: Packaging & Deployment
#### [NEW] `ztsftp/cli/generator.py`
Generates the `.whl` or standalone executable with the baked-in peer configuration.

## Verification Plan

### Automated Tests
- `pytest` suite covering crypto generation, mTLS connection handshakes, Network Trust Signatures, and File Analysis policy evaluation.

### Manual Verification
- We will spin up two separate peer instances locally.
- Peer A will configure itself, generate identities, and attempt to connect to Peer B.
- Peer B will validate Peer A's certificate, Network Trust Signature, and establish an SFTP session.
- We will execute a file transfer and monitor the logging service to verify that the file passed through the 10-stage analysis gateway.
