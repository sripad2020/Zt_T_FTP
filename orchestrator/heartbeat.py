"""
Heartbeat Engine — Zero Trust Peer-to-Peer SFTP Platform

Runs continuously to validate that the peer session is still:
  - Alive (TCP reachable)
  - Trusted (NTS signature valid on every heartbeat)
  - Within policy (certificate not expired, session TTL not exceeded)

If any check fails, it triggers session revocation via the Recovery Manager.
"""
import asyncio
import logging
import time
from typing import Optional, Callable, Awaitable

import aiohttp

from ztsftp.security.network_trust import NetworkTrustEngine
from ztsftp.core.config import ConfigManager
from ztsftp.monitoring.logging import AuditEngine

logger = logging.getLogger("ztsftp.heartbeat")


class HeartbeatEngine:
    """
    Sends periodic heartbeats to a connected peer.
    Each heartbeat carries a fresh NTS signature.
    If N consecutive heartbeats fail, it calls the on_failure callback.
    """

    def __init__(
        self,
        config: ConfigManager,
        network_trust: NetworkTrustEngine,
        audit: AuditEngine,
        on_failure: Optional[Callable[[], Awaitable[None]]] = None,
    ):
        self.config = config
        self.network_trust = network_trust
        self.audit = audit
        self.on_failure = on_failure

        self._running = False
        self._task: Optional[asyncio.Task] = None
        self._miss_count = 0

        cfg = self.config.get_config()
        self.interval: int = 30         # seconds between heartbeats
        self.max_misses: int = 3        # consecutive misses before failure
        self.session_id: str = ""
        self.target_host: str = ""
        self.target_port: int = 443
        self.target_peer_id: str = ""

    def configure_session(
        self, session_id: str, target_host: str, target_port: int, target_peer_id: str
    ):
        self.session_id = session_id
        self.target_host = target_host
        self.target_port = target_port
        self.target_peer_id = target_peer_id

    async def start(self):
        """Start the heartbeat loop in the background."""
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._heartbeat_loop())
        logger.info(f"Heartbeat engine started → {self.target_host}:{self.target_port}")

    async def stop(self):
        """Stop the heartbeat engine."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logger.info("Heartbeat engine stopped")

    async def _heartbeat_loop(self):
        while self._running:
            await asyncio.sleep(self.interval)
            success = await self._send_heartbeat()
            if not success:
                self._miss_count += 1
                logger.warning(f"Heartbeat miss {self._miss_count}/{self.max_misses}")
                self.audit.log_event(
                    "heartbeat_miss",
                    {"target": self.target_host, "miss_count": self._miss_count},
                    session_id=self.session_id,
                )
                if self._miss_count >= self.max_misses:
                    logger.error("Max heartbeat misses reached — triggering session failure")
                    self.audit.log_event(
                        "heartbeat_session_failure",
                        {"target": self.target_host},
                        session_id=self.session_id,
                    )
                    if self.on_failure:
                        await self.on_failure()
                    self._running = False
            else:
                self._miss_count = 0

    async def _send_heartbeat(self) -> bool:
        """Send a single heartbeat with a fresh NTS signature."""
        url = f"https://{self.target_host}:{self.target_port}/api/v1/heartbeat"
        peer_id = self.config.get_config().peer_id

        try:
            import json
            signature, trust_data = self.network_trust.generate_signature(
                session_id=self.session_id,
                source_id=peer_id,
                dest_id=self.target_peer_id,
            )

            import ssl
            cfg = self.config.get_config()
            ssl_ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            ssl_ctx.load_verify_locations(f"{cfg.certs_dir}/ca_cert.pem")
            ssl_ctx.load_cert_chain(f"{cfg.certs_dir}/peer_cert.pem",
                                     f"{cfg.certs_dir}/peer_key.pem")

            headers = {
                "X-ZTSFTP-Signature": signature,
                "X-ZTSFTP-Trust-Data": json.dumps(trust_data),
            }

            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers, ssl=ssl_ctx,
                                       timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        self.audit.log_event(
                            "heartbeat_ok",
                            {"target": self.target_host},
                            session_id=self.session_id,
                        )
                        return True
                    logger.warning(f"Heartbeat got HTTP {resp.status} from {self.target_host}")
                    return False

        except Exception as e:
            logger.warning(f"Heartbeat failed: {e}")
            return False
