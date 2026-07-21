import yaml
import os
import dataclasses
from typing import Dict, Any, List, Optional
from pathlib import Path


@dataclasses.dataclass
class NetworkConfig:
    internal_port: int = 443
    external_port: int = 334
    default_lan_ip: str = "0.0.0.0"
    allowed_interfaces: List[str] = dataclasses.field(default_factory=list)
    allowed_networks: List[str] = dataclasses.field(default_factory=list)
    trusted_peers: List[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class EncryptionConfig:
    tls_version: str = "TLSv1.3"
    file_encryption: str = "AES-256-GCM"
    integrity: str = "SHA-512"
    message_authentication: str = "HMAC-SHA-512"


@dataclasses.dataclass
class PeerConfig:
    peer_id: str
    network: NetworkConfig = dataclasses.field(default_factory=NetworkConfig)
    encryption: EncryptionConfig = dataclasses.field(default_factory=EncryptionConfig)
    keys_dir: str = ".ztsftp/keys"
    certs_dir: str = ".ztsftp/certs"
    logs_dir: str = ".ztsftp/logs"
    data_dir: str = ".ztsftp/data"


class ConfigManager:
    """Manages the configuration state for the peer."""

    def __init__(self, config_path: str = "config.yaml"):
        self.config_path = Path(config_path)
        self.config: Optional[PeerConfig] = None
        self.raw_config: Dict[str, Any] = {}
        self.load()

    def load(self):
        """Loads the configuration from a YAML file."""
        if not self.config_path.exists():
            # Initial default config if none exists, this will be populated via the wizard
            self.config = PeerConfig(peer_id="uninitialized")
            return

        with open(self.config_path, "r") as f:
            self.raw_config = yaml.safe_load(f) or {}

        # Basic parse mapping - in a production scenario we'd use a robust validation library like pydantic
        net_conf = self.raw_config.get("network", {})
        enc_conf = self.raw_config.get("encryption", {})

        network = NetworkConfig(
            internal_port=net_conf.get("internal_port", 443),
            external_port=net_conf.get("external_port", 334),
            default_lan_ip=net_conf.get("default_lan_ip", "0.0.0.0"),
            allowed_interfaces=net_conf.get("allowed_interfaces", []),
            allowed_networks=net_conf.get("allowed_networks", []),
            trusted_peers=net_conf.get("trusted_peers", []),
        )

        encryption = EncryptionConfig(
            tls_version=enc_conf.get("tls_version", "TLSv1.3"),
            file_encryption=enc_conf.get("file_encryption", "AES-256-GCM"),
            integrity=enc_conf.get("integrity", "SHA-512"),
            message_authentication=enc_conf.get("message_authentication", "HMAC-SHA-512"),
        )

        self.config = PeerConfig(
            peer_id=self.raw_config.get("peer_id", "unknown"),
            network=network,
            encryption=encryption,
            keys_dir=self.raw_config.get("keys_dir", ".ztsftp/keys"),
            certs_dir=self.raw_config.get("certs_dir", ".ztsftp/certs"),
            logs_dir=self.raw_config.get("logs_dir", ".ztsftp/logs"),
            data_dir=self.raw_config.get("data_dir", ".ztsftp/data"),
        )

    def save(self):
        """Saves the current configuration to the YAML file."""
        if not self.config:
            raise ValueError("No configuration to save.")

        dump_dict = {
            "peer_id": self.config.peer_id,
            "keys_dir": self.config.keys_dir,
            "certs_dir": self.config.certs_dir,
            "logs_dir": self.config.logs_dir,
            "data_dir": self.config.data_dir,
            "network": dataclasses.asdict(self.config.network),
            "encryption": dataclasses.asdict(self.config.encryption),
        }

        with open(self.config_path, "w") as f:
            yaml.safe_dump(dump_dict, f, default_flow_style=False)

    def get_config(self) -> PeerConfig:
        if not self.config:
            raise RuntimeError("Config not loaded")
        return self.config
