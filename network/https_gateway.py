import asyncio
import ssl
import json
from aiohttp import web
from typing import Dict, Any

from ztsftp.core.config import ConfigManager
from ztsftp.security.device_trust import DeviceTrustManager
from ztsftp.security.network_trust import NetworkTrustEngine
from ztsftp.monitoring.logging import AuditEngine


class HTTPSGateway:
    """Asyncio-based HTTPS listener enforcing mTLS and device trust."""

    def __init__(self, config_manager: ConfigManager, audit_engine: AuditEngine):
        self.config_manager = config_manager
        self.audit = audit_engine
        self.config = self.config_manager.get_config()
        
        self.device_trust = DeviceTrustManager()
        self.network_trust = NetworkTrustEngine()
        
        self.app = web.Application()
        self.app.add_routes([
            web.post('/api/v1/handshake', self.handle_handshake),
            web.get('/api/v1/heartbeat', self.handle_heartbeat)
        ])

    def get_ssl_context(self) -> ssl.SSLContext:
        """Configures the SSL context for mutual TLS (mTLS)."""
        ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        
        ca_cert = f"{self.config.certs_dir}/ca_cert.pem"
        peer_cert = f"{self.config.certs_dir}/peer_cert.pem"
        peer_key = f"{self.config.certs_dir}/peer_key.pem"
        
        # Require the client to provide a valid certificate (mTLS)
        ssl_context.verify_mode = ssl.CERT_REQUIRED
        ssl_context.load_verify_locations(ca_cert)
        ssl_context.load_cert_chain(peer_cert, peer_key)
        
        return ssl_context

    async def handle_handshake(self, request: web.Request) -> web.Response:
        """Handles the initial Zero Trust handshake."""
        # 1. TLS and Certificate identity are implicitly verified by aiohttp/ssl by this point.
        # We can extract the client cert details if needed.
        
        try:
            payload = await request.json()
            
            # 2. Extract and Validate Device Trust Identity
            peer_identity = payload.get("device_identity", {})
            if not self.device_trust.validate_peer_identity(peer_identity):
                self.audit.log_event("handshake_failed", {"reason": "invalid_device_identity"})
                return web.Response(status=403, text="Invalid Device Identity")
                
            # 3. Extract and Validate Network Trust Signature
            signature = request.headers.get("X-ZTSFTP-Signature")
            trust_data_str = request.headers.get("X-ZTSFTP-Trust-Data")
            
            if not signature or not trust_data_str:
                self.audit.log_event("handshake_failed", {"reason": "missing_trust_signature"})
                return web.Response(status=401, text="Missing Trust Signature")
                
            trust_data = json.loads(trust_data_str)
            if not self.network_trust.verify_signature(signature, trust_data, expected_dest_id=self.config.peer_id):
                 self.audit.log_event("handshake_failed", {"reason": "invalid_trust_signature"})
                 return web.Response(status=401, text="Invalid Trust Signature")
                 
            self.audit.log_event("handshake_success", {"peer_id": trust_data.get("source")})
            
            # Return our own device identity to complete the mutual exchange
            response_data = {
                "status": "success",
                "device_identity": self.device_trust.load_identity(),
                # In phase 4, we'd also return connection details for the SFTP subsystem here
                "sftp_port": 2222 
            }
            return web.json_response(response_data)
            
        except Exception as e:
             self.audit.log_event("handshake_error", {"error": str(e)})
             return web.Response(status=500, text="Internal Server Error")

    async def handle_heartbeat(self, request: web.Request) -> web.Response:
         return web.Response(text="OK")

    async def start(self):
        """Starts the HTTPS Gateway server."""
        runner = web.AppRunner(self.app)
        await runner.setup()
        
        ssl_context = self.get_ssl_context()
        site = web.TCPSite(
            runner, 
            self.config.network.default_lan_ip, 
            self.config.network.internal_port, 
            ssl_context=ssl_context
        )
        
        self.audit.log_event("gateway_started", {"port": self.config.network.internal_port})
        await site.start()
        
        # Keep running
        while True:
            await asyncio.sleep(3600)
