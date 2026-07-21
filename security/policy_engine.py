"""
Policy Engine — Zero Trust Peer-to-Peer SFTP Platform
Evaluates all security decisions against YAML-configured policies.
Every trust decision flows through this engine.
"""
import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any, List, Optional

logger = logging.getLogger("ztsftp.policy")


class PolicyAction(str, Enum):
    ALLOW = "Allow"
    REJECT = "Reject"
    QUARANTINE = "Quarantine"
    ENCRYPT = "Encrypt"
    REQUIRE_APPROVAL = "RequireApproval"
    LOG_ONLY = "LogOnly"


@dataclass
class PolicyRule:
    """A single named policy rule with conditions and a resulting action."""
    name: str
    enabled: bool = True
    conditions: Dict[str, Any] = field(default_factory=dict)
    action: PolicyAction = PolicyAction.REJECT
    priority: int = 100  # Lower = higher priority


@dataclass
class FilePolicy:
    max_size_bytes: int = 1024 * 1024 * 1024  # 1 GB
    banned_extensions: List[str] = field(default_factory=lambda: [
        ".exe", ".com", ".bat", ".cmd", ".sh", ".vbs", ".ps1",
        ".msi", ".dll", ".scr", ".pif", ".jar"
    ])
    allowed_mime_types: List[str] = field(default_factory=list)  # empty = allow all
    max_risk_score: int = 80       # above this → Quarantine
    approval_risk_score: int = 50  # above this → RequireApproval
    dlp_action: PolicyAction = PolicyAction.REJECT
    malware_action: PolicyAction = PolicyAction.QUARANTINE


@dataclass
class NetworkPolicy:
    allowed_cidrs: List[str] = field(default_factory=list)
    trusted_peer_ids: List[str] = field(default_factory=list)
    max_session_duration_seconds: int = 3600
    heartbeat_interval_seconds: int = 30
    heartbeat_max_misses: int = 3
    replay_window_seconds: int = 30


@dataclass
class AuthPolicy:
    require_mtls: bool = True
    require_device_trust: bool = True
    require_nts: bool = True
    cert_pinning_enabled: bool = True
    session_token_ttl_seconds: int = 3600


class PolicyEngine:
    """
    Central policy evaluation engine.
    All security decisions must pass through here.
    Policies are loaded from the YAML config and can be hot-reloaded.
    """

    def __init__(self, raw_policy: Dict[str, Any] = None):
        raw = raw_policy or {}
        self.file_policy = self._parse_file_policy(raw.get("file", {}))
        self.network_policy = self._parse_network_policy(raw.get("network", {}))
        self.auth_policy = self._parse_auth_policy(raw.get("auth", {}))
        self.custom_rules: List[PolicyRule] = self._parse_custom_rules(raw.get("rules", []))

    # ── Parsing ──────────────────────────────────────────────────────────────

    def _parse_file_policy(self, raw: Dict) -> FilePolicy:
        p = FilePolicy()
        if "max_size_bytes" in raw:
            p.max_size_bytes = int(raw["max_size_bytes"])
        if "banned_extensions" in raw:
            p.banned_extensions = [e.lower() for e in raw["banned_extensions"]]
        if "allowed_mime_types" in raw:
            p.allowed_mime_types = raw["allowed_mime_types"]
        if "max_risk_score" in raw:
            p.max_risk_score = int(raw["max_risk_score"])
        if "approval_risk_score" in raw:
            p.approval_risk_score = int(raw["approval_risk_score"])
        if "dlp_action" in raw:
            p.dlp_action = PolicyAction(raw["dlp_action"])
        if "malware_action" in raw:
            p.malware_action = PolicyAction(raw["malware_action"])
        return p

    def _parse_network_policy(self, raw: Dict) -> NetworkPolicy:
        p = NetworkPolicy()
        for key in ["allowed_cidrs", "trusted_peer_ids"]:
            if key in raw:
                setattr(p, key, raw[key])
        for key in ["max_session_duration_seconds", "heartbeat_interval_seconds",
                    "heartbeat_max_misses", "replay_window_seconds"]:
            if key in raw:
                setattr(p, key, int(raw[key]))
        return p

    def _parse_auth_policy(self, raw: Dict) -> AuthPolicy:
        p = AuthPolicy()
        for key in ["require_mtls", "require_device_trust", "require_nts", "cert_pinning_enabled"]:
            if key in raw:
                setattr(p, key, bool(raw[key]))
        if "session_token_ttl_seconds" in raw:
            p.session_token_ttl_seconds = int(raw["session_token_ttl_seconds"])
        return p

    def _parse_custom_rules(self, raw_rules: List[Dict]) -> List[PolicyRule]:
        rules = []
        for r in raw_rules:
            try:
                rules.append(PolicyRule(
                    name=r["name"],
                    enabled=r.get("enabled", True),
                    conditions=r.get("conditions", {}),
                    action=PolicyAction(r.get("action", "Reject")),
                    priority=r.get("priority", 100),
                ))
            except Exception as e:
                logger.warning(f"Failed to parse policy rule {r}: {e}")
        return sorted(rules, key=lambda x: x.priority)

    # ── Evaluation ───────────────────────────────────────────────────────────

    def evaluate_file(self, filename: str, size: int, mime_type: Optional[str],
                      risk_score: int, flags: Dict[str, bool]) -> PolicyAction:
        """
        Evaluate a file against all file policies.
        Returns the most restrictive action.
        """
        import os
        _, ext = os.path.splitext(filename)

        # Hard blocks first
        if ext.lower() in self.file_policy.banned_extensions:
            logger.warning(f"File blocked — banned extension: {ext}")
            return PolicyAction.REJECT

        if size > self.file_policy.max_size_bytes:
            logger.warning(f"File blocked — too large: {size} bytes")
            return PolicyAction.REJECT

        if self.file_policy.allowed_mime_types and mime_type:
            if mime_type not in self.file_policy.allowed_mime_types:
                logger.warning(f"File blocked — disallowed MIME type: {mime_type}")
                return PolicyAction.REJECT

        if flags.get("malware_detected"):
            return self.file_policy.malware_action

        if flags.get("dlp_triggered"):
            return self.file_policy.dlp_action

        # Risk score threshold
        if risk_score >= self.file_policy.max_risk_score:
            return PolicyAction.QUARANTINE
        if risk_score >= self.file_policy.approval_risk_score:
            return PolicyAction.REQUIRE_APPROVAL

        return PolicyAction.ALLOW

    def evaluate_peer_connection(self, peer_id: str, peer_ip: str, cert_valid: bool,
                                  device_trust_valid: bool, nts_valid: bool) -> PolicyAction:
        """Evaluate whether a peer connection attempt should be allowed."""
        if self.auth_policy.require_mtls and not cert_valid:
            logger.warning(f"Connection rejected — invalid cert from {peer_ip}")
            return PolicyAction.REJECT

        if self.auth_policy.require_device_trust and not device_trust_valid:
            logger.warning(f"Connection rejected — device trust failed from {peer_ip}")
            return PolicyAction.REJECT

        if self.auth_policy.require_nts and not nts_valid:
            logger.warning(f"Connection rejected — NTS validation failed from {peer_ip}")
            return PolicyAction.REJECT

        if self.network_policy.trusted_peer_ids and peer_id not in self.network_policy.trusted_peer_ids:
            logger.warning(f"Connection rejected — peer {peer_id} not in trusted list")
            return PolicyAction.REJECT

        return PolicyAction.ALLOW

    def evaluate_cidr(self, ip_address: str) -> bool:
        """Returns True if the IP is within any allowed CIDR."""
        if not self.network_policy.allowed_cidrs:
            return True  # Allow all if no CIDR restrictions configured
        import ipaddress
        try:
            addr = ipaddress.ip_address(ip_address)
            return any(addr in ipaddress.ip_network(cidr, strict=False)
                       for cidr in self.network_policy.allowed_cidrs)
        except ValueError:
            return False
