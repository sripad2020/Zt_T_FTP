"""
Zero Trust Peer-to-Peer Secure SFTP Platform
Main Entry Point

Usage:
  python -m ztsftp.main --wizard          Launch interactive setup wizard
  python -m ztsftp.main --init            Auto-initialize a new peer identity
  python -m ztsftp.main --serve           Start both HTTPS+SFTP gateways
  python -m ztsftp.main --send <spec>     Send a file securely
  python -m ztsftp.main --package         Generate client installer package
  python -m ztsftp.main --status          Print current peer status and metrics
"""
import asyncio
import argparse
import sys
import uuid
import logging

from ztsftp.core.config import ConfigManager
from ztsftp.monitoring.logging import setup_logging, AuditEngine
from ztsftp.monitoring.metrics import monitoring
from ztsftp.crypto.cert_manager import CertificateManager
from ztsftp.crypto.ssh_manager import SSHManager
from ztsftp.security.device_trust import DeviceTrustManager
from ztsftp.security.network_trust import NetworkTrustEngine
from ztsftp.security.policy_engine import PolicyEngine
from ztsftp.analysis.gateway import FileAnalysisGateway
from ztsftp.network.https_gateway import HTTPSGateway
from ztsftp.network.sftp_engine import SFTPEngine
from ztsftp.network.routing import RoutingGateway
from ztsftp.orchestrator.session import SessionManager
from ztsftp.orchestrator.transfer import TransferOrchestrator
from ztsftp.orchestrator.heartbeat import HeartbeatEngine
from ztsftp.orchestrator.recovery import RecoveryManager, RevocationReason
from ztsftp.cli.generator import PackageGenerator
from ztsftp.cli.wizard import run_wizard

logger = logging.getLogger("ztsftp.main")


def _require_init(config_mgr: ConfigManager):
    """Abort if the peer has not been initialized."""
    if config_mgr.get_config().peer_id == "uninitialized":
        print("ERROR: Peer not initialized. Run with --wizard or --init first.")
        sys.exit(1)


async def cmd_init(config_mgr: ConfigManager, wizard_mode: bool = False):
    """Initialize a new peer identity (keys, certs, device trust)."""
    if wizard_mode:
        config_mgr = run_wizard()
    else:
        # Auto-mode: generate a new peer ID and use defaults
        peer_id = str(uuid.uuid4())[:8]
        cfg = config_mgr.get_config()
        cfg.peer_id = peer_id
        config_mgr.save()
        print(f"Auto-initialized peer: {peer_id}")

    cfg = config_mgr.get_config()

    print("\nGenerating Device Trust Identity...")
    dtm = DeviceTrustManager()
    dtm.generate_identity()
    print(f"  ✓ Device identity: {dtm.identity.get('hostname')} / {dtm.identity.get('os')}")

    print("Generating mTLS Certificates...")
    cert_mgr = CertificateManager(cfg.certs_dir)
    cert_mgr.initialize_ca()
    cert_mgr.generate_peer_certificate(cfg.peer_id)
    print(f"  ✓ Root CA  → {cfg.certs_dir}/ca_cert.pem")
    print(f"  ✓ Peer Cert→ {cfg.certs_dir}/peer_cert.pem")

    print("Generating SSH Key Pairs...")
    ssh_mgr = SSHManager(cfg.keys_dir)
    ssh_mgr.initialize_keys()
    print(f"  ✓ Host key → {cfg.keys_dir}/ssh_host_ed25519_key")
    print(f"  ✓ Peer key → {cfg.keys_dir}/peer_ed25519_key")

    print(f"\n✓ Peer '{cfg.peer_id}' initialized successfully!")
    print(f"  Run: python -m ztsftp.main --serve\n")


async def cmd_serve(config_mgr: ConfigManager):
    """Start the peer: HTTPS gateway + SFTP engine + routing + heartbeat."""
    cfg = config_mgr.get_config()
    setup_logging(cfg.logs_dir)
    audit = AuditEngine(f"{cfg.logs_dir}/audit.log")

    print(f"\n{'='*55}")
    print(f"  Zero Trust Peer: {cfg.peer_id}")
    print(f"  HTTPS Gateway  : {cfg.network.default_lan_ip}:{cfg.network.internal_port} (mTLS)")
    print(f"  SFTP Engine    : port 2222")
    print(f"{'='*55}\n")

    # Wire all components via dependency injection
    device_trust    = DeviceTrustManager()
    network_trust   = NetworkTrustEngine()
    policy_engine   = PolicyEngine()
    analysis        = FileAnalysisGateway()
    ssh_mgr         = SSHManager(cfg.keys_dir)
    routing         = RoutingGateway(config_mgr, audit)
    sftp_engine     = SFTPEngine(config_mgr, ssh_mgr, audit, analysis)
    session_mgr     = SessionManager(config_mgr, device_trust, network_trust, audit, sftp_engine)
    recovery_mgr    = RecoveryManager(audit)
    heartbeat       = HeartbeatEngine(config_mgr, network_trust, audit,
                                       on_failure=lambda: recovery_mgr.revoke_session(
                                           RevocationReason.HEARTBEAT_FAILURE))
    https_gw        = HTTPSGateway(config_mgr, audit)
    orchestrator    = TransferOrchestrator(session_mgr, sftp_engine, audit)

    audit.log_event("peer_started", {"peer_id": cfg.peer_id, "port": cfg.network.internal_port})
    monitoring.increment("total_connections", 0)  # Reset/register

    await asyncio.gather(
        https_gw.start(),
        sftp_engine.start_server(port=2222),
        routing.start_probing(),
    )


async def cmd_send(config_mgr: ConfigManager, send_spec: str):
    """Send a file to a remote peer.
    Format: peer_id@host:https_port/local/path:remote/path
    Example: abc123@192.168.1.10:443/files/report.pdf:uploads/report.pdf
    """
    cfg = config_mgr.get_config()
    setup_logging(cfg.logs_dir)
    audit = AuditEngine(f"{cfg.logs_dir}/audit.log")

    try:
        peer_part, rest = send_spec.split("@", 1)
        hostport, paths = rest.split("/", 1)
        host, port_str = hostport.rsplit(":", 1)
        local_path, remote_path = paths.split(":", 1)
        https_port = int(port_str)
    except Exception:
        print("ERROR: Invalid --send format.")
        print("  Expected: peer_id@host:https_port/local/path:remote/path")
        sys.exit(1)

    # Wire components
    device_trust  = DeviceTrustManager()
    network_trust = NetworkTrustEngine()
    analysis      = FileAnalysisGateway()
    ssh_mgr       = SSHManager(cfg.keys_dir)
    sftp_engine   = SFTPEngine(config_mgr, ssh_mgr, audit, analysis)
    session_mgr   = SessionManager(config_mgr, device_trust, network_trust, audit, sftp_engine)
    orchestrator  = TransferOrchestrator(session_mgr, sftp_engine, audit)

    success = await orchestrator.send_file_securely(
        target_host=host,
        target_port=https_port,
        target_peer_id=peer_part,
        local_path=local_path,
        remote_path=remote_path,
    )
    sys.exit(0 if success else 1)


def cmd_status(config_mgr: ConfigManager):
    """Print current peer status and live metrics."""
    cfg = config_mgr.get_config()
    print(f"\n{'='*55}")
    print(f"  Peer ID        : {cfg.peer_id}")
    print(f"  HTTPS Port     : {cfg.network.internal_port}")
    print(f"  External Port  : {cfg.network.external_port}")
    print(f"  Bind IP        : {cfg.network.default_lan_ip}")
    print(f"  Encryption     : {cfg.encryption.file_encryption}")
    print(f"  Integrity      : {cfg.encryption.integrity}")
    print(f"  MAC            : {cfg.encryption.message_authentication}")
    print(f"  Certs Dir      : {cfg.certs_dir}")
    print(f"  Keys Dir       : {cfg.keys_dir}")
    print(f"  Data Dir       : {cfg.data_dir}")
    print(f"  Logs Dir       : {cfg.logs_dir}")
    print(f"{'='*55}\n")
    monitoring.print_stats()


async def main():
    parser = argparse.ArgumentParser(
        description="Zero Trust P2P Secure SFTP Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--wizard",   action="store_true", help="Launch interactive setup wizard")
    parser.add_argument("--init",     action="store_true", help="Auto-initialize a new peer")
    parser.add_argument("--serve",    action="store_true", help="Start HTTPS + SFTP gateways")
    parser.add_argument("--send",     type=str,            help="Send a file: peer@host:port/local:remote")
    parser.add_argument("--package",  action="store_true", help="Generate distributable client installer")
    parser.add_argument("--status",   action="store_true", help="Show peer status and metrics")
    parser.add_argument("--config",   type=str, default="config.yaml", help="Path to config.yaml")

    args = parser.parse_args()
    config_mgr = ConfigManager(args.config)

    if args.wizard:
        await cmd_init(config_mgr, wizard_mode=True)

    elif args.init:
        await cmd_init(config_mgr, wizard_mode=False)

    elif args.serve:
        _require_init(config_mgr)
        await cmd_serve(config_mgr)

    elif args.send:
        _require_init(config_mgr)
        await cmd_send(config_mgr, args.send)

    elif args.package:
        _require_init(config_mgr)
        pkg = PackageGenerator(config_mgr)
        pkg.generate_package()

    elif args.status:
        _require_init(config_mgr)
        cmd_status(config_mgr)

    else:
        parser.print_help()


def main_sync():
    """Synchronous entry point used by the ztsftp console script."""
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nShutting down gracefully...")


if __name__ == "__main__":
    main_sync()
