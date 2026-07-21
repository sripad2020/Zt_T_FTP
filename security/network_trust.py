import hmac
import hashlib
import time
import secrets
import json
import base64
from typing import Dict, Any, Tuple, Optional


class NetworkTrustEngine:
    """Implements the Network Trust Signature (NTS) protocol."""

    def __init__(self, shared_secret: bytes = None, max_time_drift: int = 30):
        self.shared_secret = shared_secret or b"default_ztsftp_trust_secret_replace_me"
        self.max_time_drift = max_time_drift

    def generate_signature(self, session_id: str, source_id: str, dest_id: str, payload_hash: str = "") -> Tuple[str, Dict[str, Any]]:
        """
        Generates a Network Trust Signature for a request.
        """
        nonce = secrets.token_hex(16)
        timestamp = int(time.time())
        
        trust_data = {
            "session_id": session_id,
            "source": source_id,
            "dest": dest_id,
            "nonce": nonce,
            "timestamp": timestamp,
            "payload_hash": payload_hash
        }
        
        # Canonicalize the data before signing
        canonical_data = json.dumps(trust_data, sort_keys=True).encode('utf-8')
        
        signature = hmac.new(
            self.shared_secret,
            canonical_data,
            hashlib.sha512
        ).digest()
        
        signature_b64 = base64.b64encode(signature).decode('utf-8')
        return signature_b64, trust_data

    def verify_signature(self, signature_b64: str, trust_data: Dict[str, Any], expected_dest_id: str, expected_payload_hash: str = "") -> bool:
        """
        Verifies an incoming Network Trust Signature.
        """
        # 1. Validate Timestamp (Replay / Drift Protection)
        current_time = int(time.time())
        if abs(current_time - trust_data.get("timestamp", 0)) > self.max_time_drift:
            return False
            
        # 2. Validate Destination (is it meant for me?)
        if trust_data.get("dest") != expected_dest_id:
            return False
            
        # 3. Validate Payload Hash (Integrity)
        if expected_payload_hash and trust_data.get("payload_hash") != expected_payload_hash:
             return False

        # 4. Verify HMAC Signature
        canonical_data = json.dumps(trust_data, sort_keys=True).encode('utf-8')
        
        expected_signature = hmac.new(
            self.shared_secret,
            canonical_data,
            hashlib.sha512
        ).digest()
        
        try:
            provided_signature = base64.b64decode(signature_b64)
            return hmac.compare_digest(expected_signature, provided_signature)
        except Exception:
            return False
