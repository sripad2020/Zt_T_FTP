import uuid
import platform
import socket
import json
from typing import Dict, Any


class DeviceTrustManager:
    """Collects and manages the device trust identity for the peer."""

    def __init__(self, trust_file_path: str = ".ztsftp/device_trust.json"):
        self.trust_file_path = trust_file_path
        self.identity: Dict[str, Any] = {}

    def generate_identity(self) -> Dict[str, Any]:
        """Generates the hardware/OS identity of this peer device."""
        self.identity = {
            "device_uuid": str(uuid.getnode()), # Uses MAC address inherently
            "hostname": socket.gethostname(),
            "os": platform.system(),
            "os_release": platform.release(),
            "architecture": platform.machine(),
            # Add more specific fingerprints as required by policy, but keeping it minimal for now
        }
        self.save_identity()
        return self.identity

    def load_identity(self) -> Dict[str, Any]:
        """Loads the saved identity."""
        try:
            with open(self.trust_file_path, "r") as f:
                self.identity = json.load(f)
        except FileNotFoundError:
            return self.generate_identity()
        return self.identity

    def save_identity(self) -> None:
        """Saves the device identity."""
        import os
        os.makedirs(os.path.dirname(self.trust_file_path), exist_ok=True)
        with open(self.trust_file_path, "w") as f:
            json.dump(self.identity, f, indent=4)
            
    def validate_peer_identity(self, peer_identity: Dict[str, Any], policy: Dict[str, Any] = None) -> bool:
        """
        Validates the incoming peer's device identity against the local trust policy.
        For Phase 1, we just ensure it exists and looks valid.
        """
        if not peer_identity:
            return False
        
        required_keys = ["device_uuid", "hostname", "os"]
        for key in required_keys:
            if key not in peer_identity:
                return False
                
        # In a strict Zero Trust environment, we would verify the peer_identity against
        # a whitelist in the policy (e.g. allowed MAC addresses or OS versions).
        return True
