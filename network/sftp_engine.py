import asyncssh
import asyncio
import os
import logging
from typing import Optional

from ztsftp.core.config import ConfigManager
from ztsftp.crypto.ssh_manager import SSHManager
from ztsftp.monitoring.logging import AuditEngine
from ztsftp.analysis.gateway import FileAnalysisGateway

class ZTSFTPServer(asyncssh.SFTPServer):
    """Custom SFTP Server implementation integrating with the File Analysis Gateway."""
    
    def __init__(self, chan, audit_engine: AuditEngine, analysis_gateway: FileAnalysisGateway, data_dir: str):
        super().__init__(chan)
        self.audit = audit_engine
        self.analysis = analysis_gateway
        self.data_dir = data_dir
        
        # Ensure data dir exists
        os.makedirs(self.data_dir, exist_ok=True)
        self.audit.log_event("sftp_server_initialized", {"data_dir": self.data_dir})

    def _get_local_path(self, virtual_path: str) -> str:
        """Translates virtual SFTP path to local filesystem path."""
        # Security: Prevent directory traversal
        clean_path = os.path.normpath(f"/{virtual_path}").lstrip("/")
        return os.path.join(self.data_dir, clean_path)

    async def _analyze_file_before_store(self, temp_path: str, original_filename: str) -> bool:
         """Runs the file through the analysis gateway before persisting it."""
         self.audit.log_event("file_analysis_started", {"filename": original_filename})
         verdict = await self.analysis.inspect_file(temp_path, original_filename)
         
         if verdict.get("action") != "Allow":
             self.audit.log_event("file_rejected_by_policy", {"filename": original_filename, "verdict": verdict})
             return False
             
         self.audit.log_event("file_analysis_passed", {"filename": original_filename})
         return True

    def open(self, path: str, pflags: int, attrs: asyncssh.SFTPAttrs):
         """Intercept file open. 
         For writing, we might want to write to a temporary location first,
         then analyze upon close before moving to the final path.
         Due to asyncssh limitations on intercepting close seamlessly for analysis without a custom file object,
         in a full implementation we would wrap the returned file object to hook the close() method.
         For this PoC, we will assume standard SFTP file handling and a post-transfer scan trigger.
         """
         local_path = self._get_local_path(path)
         self.audit.log_event("sftp_file_open", {"path": path, "local_path": local_path, "flags": pflags})
         
         # Note: A true Zero Trust implementation would stream this into the analysis gateway
         # as it arrives, or quarantine it in a temp dir until the transfer finishes and it can be scanned.
         # For simplicity in this mock, we let asyncssh handle the write directly to the data dir.
         
         # In a real implementation we would return a custom SFTPFile subclass here.
         return super().open(path, pflags, attrs)
         
    def remove(self, path: str) -> None:
         local_path = self._get_local_path(path)
         self.audit.log_event("sftp_file_remove", {"path": path})
         super().remove(path)
         
    def rename(self, oldpath: str, newpath: str) -> None:
         self.audit.log_event("sftp_file_rename", {"old": oldpath, "new": newpath})
         super().rename(oldpath, newpath)


class ZTSFTPServerWrapper(asyncssh.SSHServer):
     def __init__(self, audit_engine: AuditEngine, analysis_gateway: FileAnalysisGateway, config: ConfigManager, ssh_manager: SSHManager):
         self.audit = audit_engine
         self.analysis = analysis_gateway
         self.config = config
         self.ssh_manager = ssh_manager

     def connection_made(self, conn: asyncssh.SSHServerConnection):
         self.audit.log_event("ssh_connection_made", {"client": conn.get_extra_info('peername')})
         print(f"SSH connection received from {conn.get_extra_info('peername')}")

     def connection_lost(self, exc):
         if exc:
             self.audit.log_event("ssh_connection_lost", {"error": str(exc)})
         else:
             self.audit.log_event("ssh_connection_closed", {})
         print("SSH connection closed.")

     def begin_auth(self, username: str):
         # We expect the client to authenticate using their peer key
         return True

     def public_key_auth_supported(self):
         return True

     def validate_public_key(self, username: str, key: asyncssh.SSHKey):
         authorized_keys = self.ssh_manager.get_authorized_keys()
         
         # We don't care about username, just that the key is in our authorized list
         for auth_key in authorized_keys:
             if auth_key == key:
                 self.audit.log_event("ssh_auth_success", {"key_type": key.algorithm})
                 return True
                 
         self.audit.log_event("ssh_auth_failed", {"key_type": key.algorithm})
         return False

     def server_requested(self, listen_host, listen_port):
         return False

     def session_requested(self):
         return asyncssh.SSHServerSession() # Basic session, allows subsystem requests

     def sftp_requested(self):
          return ZTSFTPServer(None, self.audit, self.analysis, self.config.get_config().data_dir)


class SFTPEngine:
    """Manages the AsyncSSH Server and Client."""

    def __init__(self, config_manager: ConfigManager, ssh_manager: SSHManager, audit_engine: AuditEngine, analysis_gateway: FileAnalysisGateway):
        self.config = config_manager
        self.ssh_manager = ssh_manager
        self.audit = audit_engine
        self.analysis = analysis_gateway
        self.server = None

    async def start_server(self, port: int = 2222):
        """Starts the SFTP SSH listener."""
        
        self.ssh_manager.initialize_keys()
        
        def server_factory():
            return ZTSFTPServerWrapper(self.audit, self.analysis, self.config, self.ssh_manager)

        self.server = await asyncssh.create_server(
            server_factory,
            host=self.config.get_config().network.default_lan_ip,
            port=port,
            server_host_keys=[self.ssh_manager.host_key_path],
        )
        
        self.audit.log_event("sftp_engine_started", {"port": port})
        print(f"SFTP Engine listening on port {port}")

    async def stop_server(self):
         if self.server:
             self.server.close()
             await self.server.wait_closed()
             self.audit.log_event("sftp_engine_stopped", {})

    async def send_file(self, target_host: str, target_port: int, local_file_path: str, remote_file_path: str):
        """Connects to a peer and sends a file via SFTP."""
        
        # 1. Pre-transfer analysis
        self.audit.log_event("sftp_client_send_started", {"target": target_host, "file": local_file_path})
        verdict = await self.analysis.inspect_file(local_file_path, os.path.basename(local_file_path))
        
        if verdict.get("action") != "Allow":
            self.audit.log_event("sftp_client_send_blocked", {"file": local_file_path, "verdict": verdict})
            raise RuntimeError(f"File sending blocked by policy: {verdict}")

        # 2. Establish connection
        # Important: We specify the client keys to use for authentication
        async with asyncssh.connect(
            target_host, 
            port=target_port,
            username='ztsftp', # Username doesn't matter much in this key-based P2P setup
            client_keys=[self.ssh_manager.peer_key_path],
            known_hosts=None # In a real scenario, we'd pin the remote host key
        ) as conn:
            
            # 3. Open SFTP subsystem
            async with conn.start_sftp_client() as sftp:
                self.audit.log_event("sftp_client_transferring", {"file": local_file_path})
                # 4. Transfer
                await sftp.put(local_file_path, remote_file_path)
                self.audit.log_event("sftp_client_send_completed", {"file": local_file_path})
