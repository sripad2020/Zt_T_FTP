from typing import Optional

from ztsftp.orchestrator.session import SessionManager
from ztsftp.network.sftp_engine import SFTPEngine
from ztsftp.monitoring.logging import AuditEngine

class TransferOrchestrator:
    """High-level API for triggering secure file transfers."""
    
    def __init__(self, session_manager: SessionManager, sftp_engine: SFTPEngine, audit: AuditEngine):
        self.session_manager = session_manager
        self.sftp = sftp_engine
        self.audit = audit
        
    async def send_file_securely(self, target_host: str, target_port: int, target_peer_id: str, local_path: str, remote_path: str) -> bool:
        """
        Orchestrates the full flow:
        1. Establish Trust (Handshake)
        2. Transfer File via SFTP (Pre/Post analysis handles by Gateway)
        """
        self.audit.log_event("transfer_orchestration_started", {"target": target_host, "file": local_path})
        
        # 1. Establish Zero Trust Session
        remote_sftp_port = await self.session_manager.establish_session(
            target_host=target_host,
            target_port=target_port,
            target_peer_id=target_peer_id
        )
        
        if not remote_sftp_port:
            self.audit.log_event("transfer_orchestration_failed", {"reason": "session_establishment_failed"})
            print(f"Failed to establish trust session with {target_peer_id} at {target_host}:{target_port}")
            return False
            
        # 2. Execute Transfer via SFTP Engine
        try:
             await self.sftp.send_file(
                 target_host=target_host,
                 target_port=remote_sftp_port,
                 local_file_path=local_path,
                 remote_file_path=remote_path
             )
             self.audit.log_event("transfer_orchestration_success", {"file": local_path})
             print(f"Successfully transferred {local_path} to {target_peer_id}")
             return True
             
        except Exception as e:
             self.audit.log_event("transfer_orchestration_failed", {"error": str(e)})
             print(f"Transfer failed: {e}")
             return False
