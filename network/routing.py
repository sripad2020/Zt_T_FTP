"""
Routing Gateway — Zero Trust Peer-to-Peer SFTP Platform

Manages peer routing table:
  - Discovers peers via configured trusted addresses
  - Tracks peer health (reachable / unreachable)
  - Selects the best route for a transfer
  - Supports future multi-hop routing
"""
import asyncio
import logging
import socket
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ztsftp.core.config import ConfigManager
from ztsftp.monitoring.logging import AuditEngine

logger = logging.getLogger("ztsftp.routing")


@dataclass
class PeerRoute:
    peer_id: str
    host: str
    https_port: int = 443
    sftp_port: int = 2222
    reachable: bool = False
    last_checked: float = 0.0
    latency_ms: float = -1.0
    metadata: Dict = field(default_factory=dict)


class RoutingGateway:
    """
    Maintains a live routing table of known peers.
    Probes each peer periodically to determine reachability.
    """

    def __init__(self, config: ConfigManager, audit: AuditEngine):
        self.config = config
        self.audit = audit
        self._routes: Dict[str, PeerRoute] = {}
        self._running = False
        self._probe_interval = 60  # seconds

        # Pre-populate from config
        cfg = config.get_config()
        for peer_addr in cfg.network.trusted_peers:
            self._add_peer_from_string(peer_addr)

    def _add_peer_from_string(self, addr: str):
        """Parse 'peer_id@host:port' or 'host:port' entries from config."""
        try:
            if "@" in addr:
                peer_id, hostport = addr.split("@", 1)
            else:
                peer_id = addr
                hostport = addr

            if ":" in hostport:
                host, port = hostport.rsplit(":", 1)
                https_port = int(port)
            else:
                host = hostport
                https_port = 443

            self.register_peer(peer_id, host, https_port)
        except Exception as e:
            logger.warning(f"Failed to parse peer address '{addr}': {e}")

    def register_peer(self, peer_id: str, host: str,
                      https_port: int = 443, sftp_port: int = 2222):
        """Register a known peer in the routing table."""
        self._routes[peer_id] = PeerRoute(
            peer_id=peer_id,
            host=host,
            https_port=https_port,
            sftp_port=sftp_port,
        )
        logger.info(f"Registered peer route: {peer_id} → {host}:{https_port}")

    def get_route(self, peer_id: str) -> Optional[PeerRoute]:
        return self._routes.get(peer_id)

    def get_all_routes(self) -> List[PeerRoute]:
        return list(self._routes.values())

    def get_reachable_peers(self) -> List[PeerRoute]:
        return [r for r in self._routes.values() if r.reachable]

    async def probe_peer(self, route: PeerRoute) -> bool:
        """TCP probe to check if a peer is reachable."""
        start = time.monotonic()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(route.host, route.https_port),
                timeout=5.0,
            )
            writer.close()
            await writer.wait_closed()
            latency = (time.monotonic() - start) * 1000
            route.reachable = True
            route.latency_ms = round(latency, 2)
            route.last_checked = time.time()
            return True
        except Exception:
            route.reachable = False
            route.latency_ms = -1.0
            route.last_checked = time.time()
            return False

    async def start_probing(self):
        """Background loop that continuously probes all known peers."""
        self._running = True
        while self._running:
            for route in list(self._routes.values()):
                reachable = await self.probe_peer(route)
                self.audit.log_event(
                    "peer_probe",
                    {
                        "peer_id": route.peer_id,
                        "host": route.host,
                        "reachable": reachable,
                        "latency_ms": route.latency_ms,
                    },
                )
            await asyncio.sleep(self._probe_interval)

    def stop_probing(self):
        self._running = False

    def detect_local_ip(self) -> str:
        """Auto-detect the active LAN IP of this machine."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                return s.getsockname()[0]
        except Exception:
            return "127.0.0.1"
