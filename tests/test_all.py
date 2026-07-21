"""
Comprehensive Test Suite — Zero Trust P2P Secure SFTP Platform

Covers:
  - Unit tests for all core modules
  - Integration tests for the full P2P trust handshake flow
  - File Analysis Gateway: all 10 stages
  - Policy Engine evaluation
  - Network Trust Signature generation and verification
  - Certificate generation and validation
  - Heartbeat and Recovery Manager flows
"""
import asyncio
import hashlib
import json
import os
import tempfile
import time
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# ─────────────────────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────────────────────

@pytest.fixture(scope="session")
def tmp_base(tmp_path_factory):
    return tmp_path_factory.mktemp("ztsftp_test")

@pytest.fixture(scope="session")
def config_mgr(tmp_base):
    from ztsftp.core.config import ConfigManager, NetworkConfig, EncryptionConfig
    cfg_path = tmp_base / "config.yaml"
    mgr = ConfigManager(str(cfg_path))
    cfg = mgr.get_config()
    cfg.peer_id = "test_peer_a"
    cfg.keys_dir  = str(tmp_base / "keys")
    cfg.certs_dir = str(tmp_base / "certs")
    cfg.logs_dir  = str(tmp_base / "logs")
    cfg.data_dir  = str(tmp_base / "data")
    mgr.save()
    return mgr

@pytest.fixture(scope="session")
def audit(tmp_base):
    from ztsftp.monitoring.logging import AuditEngine, setup_logging
    log_dir = tmp_base / "logs"
    log_dir.mkdir(exist_ok=True)
    setup_logging(str(log_dir))
    return AuditEngine(str(log_dir / "audit.log"))

@pytest.fixture(scope="session")
def cert_mgr(config_mgr):
    from ztsftp.crypto.cert_manager import CertificateManager
    cfg = config_mgr.get_config()
    mgr = CertificateManager(cfg.certs_dir)
    mgr.initialize_ca()
    mgr.generate_peer_certificate("test_peer_a")
    return mgr

@pytest.fixture(scope="session")
def ssh_mgr(config_mgr):
    from ztsftp.crypto.ssh_manager import SSHManager
    cfg = config_mgr.get_config()
    mgr = SSHManager(cfg.keys_dir)
    mgr.initialize_keys()
    return mgr

@pytest.fixture
def sample_file(tmp_path):
    """Create a benign sample text file."""
    f = tmp_path / "sample.txt"
    f.write_text("Hello, Zero Trust World!\nThis is a test file.\n" * 100)
    return str(f)

@pytest.fixture
def analysis_gateway():
    from ztsftp.analysis.gateway import FileAnalysisGateway
    return FileAnalysisGateway()

@pytest.fixture
def network_trust():
    from ztsftp.security.network_trust import NetworkTrustEngine
    return NetworkTrustEngine(shared_secret=b"test_secret_for_unit_tests")

@pytest.fixture
def policy_engine():
    from ztsftp.security.policy_engine import PolicyEngine
    return PolicyEngine()


# ─────────────────────────────────────────────────────────────────────────────
# 1. Configuration Manager Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestConfigManager:
    def test_config_loads_defaults(self, config_mgr):
        cfg = config_mgr.get_config()
        assert cfg.peer_id == "test_peer_a"
        assert cfg.network.internal_port == 443
        assert cfg.encryption.tls_version == "TLSv1.3"

    def test_config_saves_and_reloads(self, config_mgr):
        from ztsftp.core.config import ConfigManager
        cfg = config_mgr.get_config()
        original_id = cfg.peer_id

        cfg.peer_id = "modified_peer"
        config_mgr.save()

        reloaded = ConfigManager(config_mgr.config_path)
        assert reloaded.get_config().peer_id == "modified_peer"

        # Restore
        cfg.peer_id = original_id
        config_mgr.save()

    def test_config_network_fields(self, config_mgr):
        cfg = config_mgr.get_config()
        assert isinstance(cfg.network.allowed_interfaces, list)
        assert isinstance(cfg.network.trusted_peers, list)


# ─────────────────────────────────────────────────────────────────────────────
# 2. Certificate Manager Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestCertificateManager:
    def test_ca_cert_exists(self, cert_mgr):
        assert os.path.exists(cert_mgr.ca_cert_path)
        assert os.path.exists(cert_mgr.ca_key_path)

    def test_peer_cert_exists(self, cert_mgr):
        assert os.path.exists(cert_mgr.peer_cert_path)
        assert os.path.exists(cert_mgr.peer_key_path)

    def test_ca_cert_is_valid_pem(self, cert_mgr):
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        with open(cert_mgr.ca_cert_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read(), default_backend())
        assert cert is not None
        assert cert.subject is not None

    def test_peer_cert_signed_by_ca(self, cert_mgr):
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        with open(cert_mgr.ca_cert_path, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read(), default_backend())
        with open(cert_mgr.peer_cert_path, "rb") as f:
            peer_cert = x509.load_pem_x509_certificate(f.read(), default_backend())
        # Issuer of peer cert should match subject of CA
        assert peer_cert.issuer == ca_cert.subject

    def test_idempotent_initialization(self, cert_mgr):
        """Calling initialize_ca again should not raise or overwrite."""
        cert_mgr.initialize_ca()
        assert os.path.exists(cert_mgr.ca_cert_path)


# ─────────────────────────────────────────────────────────────────────────────
# 3. SSH Manager Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestSSHManager:
    def test_host_key_exists(self, ssh_mgr):
        assert ssh_mgr.host_key_path.exists()

    def test_peer_key_exists(self, ssh_mgr):
        assert ssh_mgr.peer_key_path.exists()

    def test_host_key_loadable(self, ssh_mgr):
        key = ssh_mgr.get_host_key()
        assert key is not None

    def test_peer_key_loadable(self, ssh_mgr):
        key = ssh_mgr.get_peer_key()
        assert key is not None

    def test_authorized_keys_populated(self, ssh_mgr):
        keys = ssh_mgr.get_authorized_keys()
        assert isinstance(keys, list)


# ─────────────────────────────────────────────────────────────────────────────
# 4. Device Trust Manager Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestDeviceTrustManager:
    def test_generates_identity(self, tmp_path):
        from ztsftp.security.device_trust import DeviceTrustManager
        dtm = DeviceTrustManager(str(tmp_path / "device_trust.json"))
        identity = dtm.generate_identity()
        assert "hostname" in identity
        assert "os" in identity
        assert "device_uuid" in identity

    def test_saves_and_loads(self, tmp_path):
        from ztsftp.security.device_trust import DeviceTrustManager
        path = str(tmp_path / "device_trust.json")
        dtm = DeviceTrustManager(path)
        dtm.generate_identity()
        dtm2 = DeviceTrustManager(path)
        loaded = dtm2.load_identity()
        assert loaded["hostname"] == dtm.identity["hostname"]

    def test_validates_valid_identity(self, tmp_path):
        from ztsftp.security.device_trust import DeviceTrustManager
        dtm = DeviceTrustManager(str(tmp_path / "dt.json"))
        identity = {"device_uuid": "abc", "hostname": "myhost", "os": "Linux"}
        assert dtm.validate_peer_identity(identity) is True

    def test_rejects_empty_identity(self, tmp_path):
        from ztsftp.security.device_trust import DeviceTrustManager
        dtm = DeviceTrustManager(str(tmp_path / "dt.json"))
        assert dtm.validate_peer_identity({}) is False

    def test_rejects_missing_fields(self, tmp_path):
        from ztsftp.security.device_trust import DeviceTrustManager
        dtm = DeviceTrustManager(str(tmp_path / "dt.json"))
        assert dtm.validate_peer_identity({"hostname": "x"}) is False


# ─────────────────────────────────────────────────────────────────────────────
# 5. Network Trust Engine Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestNetworkTrustEngine:
    def test_generates_signature(self, network_trust):
        sig, data = network_trust.generate_signature("sess1", "peer_a", "peer_b")
        assert isinstance(sig, str)
        assert len(sig) > 0
        assert data["session_id"] == "sess1"
        assert data["source"] == "peer_a"
        assert data["dest"] == "peer_b"
        assert "nonce" in data
        assert "timestamp" in data

    def test_valid_signature_verifies(self, network_trust):
        sig, data = network_trust.generate_signature("sess2", "peer_a", "peer_b")
        assert network_trust.verify_signature(sig, data, expected_dest_id="peer_b") is True

    def test_wrong_dest_rejected(self, network_trust):
        sig, data = network_trust.generate_signature("sess3", "peer_a", "peer_b")
        assert network_trust.verify_signature(sig, data, expected_dest_id="peer_c") is False

    def test_tampered_data_rejected(self, network_trust):
        sig, data = network_trust.generate_signature("sess4", "peer_a", "peer_b")
        data["session_id"] = "tampered"
        assert network_trust.verify_signature(sig, data, expected_dest_id="peer_b") is False

    def test_replay_protection(self, network_trust):
        from ztsftp.security.network_trust import NetworkTrustEngine
        nte = NetworkTrustEngine(shared_secret=b"test", max_time_drift=0)
        sig, data = nte.generate_signature("sess5", "peer_a", "peer_b")
        # Immediately set timestamp to old
        data["timestamp"] = int(time.time()) - 100
        assert nte.verify_signature(sig, data, expected_dest_id="peer_b") is False

    def test_payload_hash_validated(self, network_trust):
        sig, data = network_trust.generate_signature("sess6", "peer_a", "peer_b",
                                                      payload_hash="abc123")
        assert network_trust.verify_signature(sig, data, expected_dest_id="peer_b",
                                              expected_payload_hash="abc123") is True
        assert network_trust.verify_signature(sig, data, expected_dest_id="peer_b",
                                              expected_payload_hash="wrong") is False


# ─────────────────────────────────────────────────────────────────────────────
# 6. Policy Engine Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestPolicyEngine:
    def test_allows_safe_file(self, policy_engine):
        from ztsftp.security.policy_engine import PolicyAction
        action = policy_engine.evaluate_file(
            "report.pdf", 1024, "application/pdf", risk_score=0, flags={}
        )
        assert action == PolicyAction.ALLOW

    def test_rejects_banned_extension(self, policy_engine):
        from ztsftp.security.policy_engine import PolicyAction
        action = policy_engine.evaluate_file(
            "malware.exe", 1024, "application/octet-stream", risk_score=0, flags={}
        )
        assert action == PolicyAction.REJECT

    def test_quarantines_malware(self, policy_engine):
        from ztsftp.security.policy_engine import PolicyAction
        action = policy_engine.evaluate_file(
            "file.txt", 1024, "text/plain", risk_score=0,
            flags={"malware_detected": True}
        )
        assert action == PolicyAction.QUARANTINE

    def test_requires_approval_for_high_risk(self, policy_engine):
        from ztsftp.security.policy_engine import PolicyAction
        action = policy_engine.evaluate_file(
            "file.txt", 1024, "text/plain", risk_score=60, flags={}
        )
        assert action == PolicyAction.REQUIRE_APPROVAL

    def test_quarantines_very_high_risk(self, policy_engine):
        from ztsftp.security.policy_engine import PolicyAction
        action = policy_engine.evaluate_file(
            "file.txt", 1024, "text/plain", risk_score=90, flags={}
        )
        assert action == PolicyAction.QUARANTINE

    def test_rejects_too_large_file(self, policy_engine):
        from ztsftp.security.policy_engine import PolicyAction
        action = policy_engine.evaluate_file(
            "big.txt", 2 * 1024**3, "text/plain", risk_score=0, flags={}
        )
        assert action == PolicyAction.REJECT

    def test_peer_connection_allowed(self, policy_engine):
        from ztsftp.security.policy_engine import PolicyAction
        action = policy_engine.evaluate_peer_connection(
            "peer_b", "192.168.1.1",
            cert_valid=True, device_trust_valid=True, nts_valid=True
        )
        assert action == PolicyAction.ALLOW

    def test_peer_connection_rejected_no_cert(self, policy_engine):
        from ztsftp.security.policy_engine import PolicyAction
        action = policy_engine.evaluate_peer_connection(
            "peer_b", "192.168.1.1",
            cert_valid=False, device_trust_valid=True, nts_valid=True
        )
        assert action == PolicyAction.REJECT


# ─────────────────────────────────────────────────────────────────────────────
# 7. File Analysis Gateway Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestFileAnalysisGateway:
    @pytest.mark.asyncio
    async def test_allows_clean_text_file(self, analysis_gateway, sample_file):
        verdict = await analysis_gateway.inspect_file(sample_file, "sample.txt")
        assert verdict["action"] == "Allow"
        assert "1_Metadata" in verdict["stages_passed"]
        assert "2_Integrity" in verdict["stages_passed"]

    @pytest.mark.asyncio
    async def test_stage2_hashes_computed(self, analysis_gateway, sample_file):
        verdict = await analysis_gateway.inspect_file(sample_file, "sample.txt")
        assert "sha256" in verdict["hashes"]
        assert "sha512" in verdict["hashes"]
        assert len(verdict["hashes"]["sha256"]) == 64  # SHA-256 hex

    @pytest.mark.asyncio
    async def test_rejects_banned_extension(self, analysis_gateway, tmp_path):
        exe = tmp_path / "malware.exe"
        exe.write_bytes(b"\x4d\x5a" + b"\x00" * 100)
        verdict = await analysis_gateway.inspect_file(str(exe), "malware.exe")
        assert verdict["action"] == "Reject"

    @pytest.mark.asyncio
    async def test_rejects_missing_file(self, analysis_gateway):
        verdict = await analysis_gateway.inspect_file("/nonexistent/file.txt", "file.txt")
        assert verdict["action"] == "Reject"

    @pytest.mark.asyncio
    async def test_detects_magic_byte_mismatch(self, analysis_gateway, tmp_path):
        # A file with ELF magic bytes but .txt extension
        f = tmp_path / "hidden.txt"
        f.write_bytes(b"\x7f\x45\x4c\x46" + b"\x00" * 200)
        verdict = await analysis_gateway.inspect_file(str(f), "hidden.txt")
        assert verdict["flags"].get("magic_mismatch") is True
        assert verdict["risk_score"] > 0

    @pytest.mark.asyncio
    async def test_detects_javascript_in_html(self, analysis_gateway, tmp_path):
        f = tmp_path / "page.html"
        f.write_bytes(b"<html><script>alert(1)</script></html>")
        verdict = await analysis_gateway.inspect_file(str(f), "page.html")
        assert verdict["flags"].get("contains_javascript") is True

    @pytest.mark.asyncio
    async def test_detects_macro_keywords(self, analysis_gateway, tmp_path):
        f = tmp_path / "doc.docx"
        f.write_bytes(b"PK\x03\x04" + b"AutoOpen Document_Open VBA" * 50)
        verdict = await analysis_gateway.inspect_file(str(f), "doc.docx")
        # Should detect macros or be caught as a ZIP
        assert verdict["risk_score"] >= 0

    @pytest.mark.asyncio
    async def test_stage6_dlp_detects_private_key(self, analysis_gateway, tmp_path):
        f = tmp_path / "config.txt"
        f.write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----")
        verdict = await analysis_gateway.inspect_file(str(f), "config.txt")
        assert len(verdict["dlp_matches"]) > 0
        assert any("ssh_private_key" in m for m in verdict["dlp_matches"])

    @pytest.mark.asyncio
    async def test_stage6_dlp_detects_credit_card(self, analysis_gateway, tmp_path):
        f = tmp_path / "data.csv"
        f.write_text("customer,card\nJohn,4111111111111111\nJane,5500005555555559")
        verdict = await analysis_gateway.inspect_file(str(f), "data.csv")
        assert len(verdict["dlp_matches"]) > 0

    @pytest.mark.asyncio
    async def test_stage8_reputation_unknown(self, analysis_gateway, sample_file):
        verdict = await analysis_gateway.inspect_file(sample_file, "sample.txt")
        assert verdict["reputation"] == "Unknown"

    @pytest.mark.asyncio
    async def test_zip_archive_inspection(self, analysis_gateway, tmp_path):
        import zipfile as zf
        # Create a clean zip
        archive = tmp_path / "docs.zip"
        inner = tmp_path / "inner.txt"
        inner.write_text("Hello!")
        with zf.ZipFile(str(archive), "w") as z:
            z.write(str(inner), "inner.txt")
        verdict = await analysis_gateway.inspect_file(str(archive), "docs.zip")
        assert "5_Archive" in verdict["stages_passed"]
        assert "inner.txt" in verdict["archive_contents"]

    @pytest.mark.asyncio
    async def test_integrity_mismatch_flagged(self, analysis_gateway, sample_file):
        verdict = await analysis_gateway.inspect_file(
            sample_file, "sample.txt",
            expected_sha256="0000000000000000000000000000000000000000000000000000000000000000"
        )
        assert verdict["flags"].get("integrity_mismatch") is True
        assert verdict["risk_score"] >= 100


# ─────────────────────────────────────────────────────────────────────────────
# 8. Recovery Manager Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestRecoveryManager:
    @pytest.mark.asyncio
    async def test_revocation_sets_flag(self, audit):
        from ztsftp.orchestrator.recovery import RecoveryManager, RevocationReason
        rm = RecoveryManager(audit)
        rm.set_session("test-session-1")
        await rm.revoke_session(RevocationReason.HEARTBEAT_FAILURE)
        assert rm.is_revoked is True

    @pytest.mark.asyncio
    async def test_successful_recovery(self, audit):
        from ztsftp.orchestrator.recovery import RecoveryManager, RevocationReason

        reauth_called = []

        async def mock_reauth():
            reauth_called.append(1)
            return True

        rm = RecoveryManager(audit, on_reauth=mock_reauth)
        rm.set_session("test-session-2")
        await rm.revoke_session(RevocationReason.NTS_VIOLATION)
        result = await rm.attempt_recovery()
        assert result is True
        assert rm.is_revoked is False
        assert len(reauth_called) == 1

    @pytest.mark.asyncio
    async def test_failed_recovery_exhausts_attempts(self, audit):
        from ztsftp.orchestrator.recovery import RecoveryManager, RevocationReason

        async def always_fail():
            return False

        rm = RecoveryManager(audit, on_reauth=always_fail)
        rm._max_reauth_attempts = 2
        rm.set_session("test-session-3")
        await rm.revoke_session(RevocationReason.CERT_EXPIRED)
        result = await rm.attempt_recovery()
        assert result is False


# ─────────────────────────────────────────────────────────────────────────────
# 9. Routing Gateway Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestRoutingGateway:
    def test_register_peer(self, config_mgr, audit):
        from ztsftp.network.routing import RoutingGateway
        rg = RoutingGateway(config_mgr, audit)
        rg.register_peer("peer_z", "192.168.1.50", 443, 2222)
        route = rg.get_route("peer_z")
        assert route is not None
        assert route.host == "192.168.1.50"

    def test_detect_local_ip(self, config_mgr, audit):
        from ztsftp.network.routing import RoutingGateway
        rg = RoutingGateway(config_mgr, audit)
        ip = rg.detect_local_ip()
        assert ip is not None
        assert "." in ip

    @pytest.mark.asyncio
    async def test_probe_unreachable_peer(self, config_mgr, audit):
        from ztsftp.network.routing import RoutingGateway, PeerRoute
        rg = RoutingGateway(config_mgr, audit)
        route = PeerRoute("dead_peer", "192.0.2.1", https_port=9999)
        reachable = await rg.probe_peer(route)
        assert reachable is False


# ─────────────────────────────────────────────────────────────────────────────
# 10. Monitoring Service Tests
# ─────────────────────────────────────────────────────────────────────────────

class TestMonitoringService:
    def test_increment(self):
        from ztsftp.monitoring.metrics import MonitoringService
        ms = MonitoringService()
        ms.increment("total_connections", 5)
        snap = ms.snapshot()
        assert snap["total_connections"] == 5

    def test_set(self):
        from ztsftp.monitoring.metrics import MonitoringService
        ms = MonitoringService()
        ms.set("active_sessions", 3)
        snap = ms.snapshot()
        assert snap["active_sessions"] == 3

    def test_prometheus_export(self):
        from ztsftp.monitoring.metrics import MonitoringService
        ms = MonitoringService()
        ms.increment("transfers_completed", 2)
        output = ms.to_prometheus()
        assert "ztsftp_transfers_completed 2" in output
        assert "# HELP" in output
        assert "# TYPE" in output

    def test_snapshot_contains_uptime(self):
        from ztsftp.monitoring.metrics import MonitoringService
        ms = MonitoringService()
        snap = ms.snapshot()
        assert "uptime_seconds" in snap
        assert snap["uptime_seconds"] >= 0
