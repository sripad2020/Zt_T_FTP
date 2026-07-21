import aiohttp
import asyncio
import json
from typing import Optional

from ztsftp.core.config import ConfigManager
from ztsftp.security.device_trust import DeviceTrustManager
from ztsftp.security.network_trust import NetworkTrustEngine
from ztsftp.monitoring.logging import AuditEngine
from ztsftp.network.sftp_engine import SFTPEngine

class SessionManager:
    """Orchestrates the end-to-end P2P session flow."""

    def __init__(self, config: ConfigManager, device_trust: DeviceTrustManager, network_trust: NetworkTrustEngine, audit: AuditEngine, sftp: SFTPEngine):
        self.config = config
        self.device_trust = device_trust
        self.network_trust = network_trust
        self.audit = audit
        self.sftp = sftp

    async def establish_session(self, target_host: str, target_port: int, target_peer_id: str) -> Optional[int]:
        """
        Executes the Phase 8 Peer-to-Peer Connection Flow.
        Returns the remote SFTP port if successful, else None.
        """
        url = f"https://{target_host}:{target_port}/api/v1/handshake"
        
        # 1. Prepare Trust Data
        session_id = f"sess_{target_peer_id}_{asyncio.get_event_loop().time()}"
        signature, trust_data = self.network_trust.generate_signature(
            session_id=session_id,
            source_id=self.config.get_config().peer_id,
            dest_id=target_peer_id
        )
        
        payload = {
            "device_identity": self.device_trust.load_identity()
        }
        
        headers = {
            "X-ZTSFTP-Signature": signature,
            "X-ZTSFTP-Trust-Data": json.dumps(trust_data),
            "Content-Type": "application/json"
        }
        
        # 2. Configure Client mTLS Context
        import ssl
        ssl_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        
        ca_cert = f"{self.config.get_config().certs_dir}/ca_cert.pem"
        peer_cert = f"{self.config.get_config().certs_dir}/peer_cert.pem"
        peer_key = f"{self.config.get_config().certs_dir}/peer_key.pem"
        
        ssl_context.load_verify_locations(ca_cert)
        ssl_context.load_cert_chain(peer_cert, peer_key)
        
        # 3. Execute Handshake
        self.audit.log_event("session_handshake_started", {"target": target_host})
        
        try:
            # Note: For testing locally without proper DNS/IP SANs in the cert, we might need to disable hostname checking
            # ssl_context.check_hostname = False
            
            async with aiohttp.ClientSession() as session:
                async with session.post(url, json=payload, headers=headers, ssl=ssl_context) as response:
                    if response.status != 200:
                        text = await response.text()
                        self.audit.log_event("session_handshake_failed", {"status": response.status, "reason": text})
                        return None
                        
                    data = await response.json()
                    
                    # 4. Validate Remote Device Identity
                    remote_identity = data.get("device_identity")
                    if not self.device_trust.validate_peer_identity(remote_identity):
                        self.audit.log_event("session_handshake_failed", {"reason": "invalid_remote_device_identity"})
                        return None
                        
                    remote_sftp_port = data.get("sftp_port")
                    self.audit.log_event("session_established", {"target": target_host, "sftp_port": remote_sftp_port})
                    return remote_sftp_port
                    
        except Exception as e:
            self.audit.log_event("session_handshake_error", {"error": str(e)})
            return None
