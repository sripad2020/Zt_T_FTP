"""
Monitoring Service & Metrics — Zero Trust Peer-to-Peer SFTP Platform

Exposes:
  - In-memory metrics counters (transfers, heartbeats, auth failures, etc.)
  - Prometheus-style text/JSON export endpoint
  - Periodic stats printing for development
"""
import time
import logging
import threading
from dataclasses import dataclass, field
from typing import Dict, Any

logger = logging.getLogger("ztsftp.monitoring")


@dataclass
class MetricsSnapshot:
    timestamp: float = field(default_factory=time.time)
    # Connection metrics
    total_connections: int = 0
    active_sessions: int = 0
    failed_handshakes: int = 0
    rejected_devices: int = 0
    nts_violations: int = 0
    # Transfer metrics
    transfers_completed: int = 0
    transfers_failed: int = 0
    transfers_quarantined: int = 0
    bytes_transferred: int = 0
    # Heartbeat metrics
    heartbeats_sent: int = 0
    heartbeats_missed: int = 0
    session_recoveries: int = 0
    # Analysis metrics
    files_analyzed: int = 0
    files_rejected: int = 0
    dlp_triggers: int = 0
    malware_detections: int = 0


class MonitoringService:
    """
    Thread-safe in-memory metrics service.
    Can export to Prometheus format or JSON.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._metrics = MetricsSnapshot()
        self._start_time = time.time()

    def increment(self, metric: str, value: int = 1):
        with self._lock:
            current = getattr(self._metrics, metric, 0)
            setattr(self._metrics, metric, current + value)

    def set(self, metric: str, value: int):
        with self._lock:
            setattr(self._metrics, metric, value)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            d = self._metrics.__dict__.copy()
            d["uptime_seconds"] = round(time.time() - self._start_time, 2)
            return d

    def to_prometheus(self) -> str:
        """Export metrics in Prometheus text format."""
        lines = []
        snap = self.snapshot()
        prefix = "ztsftp"
        for key, value in snap.items():
            if isinstance(value, (int, float)):
                lines.append(f"# HELP {prefix}_{key} Zero Trust SFTP metric")
                lines.append(f"# TYPE {prefix}_{key} gauge")
                lines.append(f"{prefix}_{key} {value}")
        return "\n".join(lines) + "\n"

    def print_stats(self):
        """Pretty-print current stats to console."""
        snap = self.snapshot()
        print("\n+============= ZTSFTP Metrics ==============+")
        for k, v in snap.items():
            if k != "timestamp":
                print(f"  {k:<35} {v}")
        print("+============================================+\n")


# Singleton — importable from anywhere
monitoring = MonitoringService()
