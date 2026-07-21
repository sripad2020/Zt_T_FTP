"""
Configuration Wizard — Zero Trust Peer-to-Peer SFTP Platform

Guides users through the initial peer setup interactively.
At the end, writes a complete config.yaml that drives the entire platform.
"""
import socket
import uuid
import os
from typing import Optional

from ztsftp.core.config import (
    ConfigManager, PeerConfig, NetworkConfig, EncryptionConfig
)


def _prompt(msg: str, default: str = "") -> str:
    """Simple prompt with a default."""
    suffix = f" [{default}]" if default else ""
    val = input(f"{msg}{suffix}: ").strip()
    return val if val else default


def _choice(msg: str, options: list, default: str = None) -> str:
    """Numbered choice prompt."""
    print(f"\n{msg}")
    for i, opt in enumerate(options, 1):
        marker = " (default)" if opt == default else ""
        print(f"  {i}. {opt}{marker}")
    while True:
        raw = input("Select [number]: ").strip()
        if not raw and default:
            return default
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1]
        print("  Invalid choice, please try again.")


def _detect_local_ip() -> str:
    """Auto-detect the active LAN IP."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def run_wizard(config_path: str = "config.yaml") -> ConfigManager:
    """
    Run the interactive configuration wizard.
    Returns a fully initialized ConfigManager.
    """
    print("\n" + "═" * 60)
    print("  Zero Trust P2P Secure SFTP Platform — Setup Wizard")
    print("═" * 60)

    # ── Peer Identity ────────────────────────────────────────────
    print("\n[1/5] Peer Identity")
    peer_id = _prompt("Enter a unique Peer ID", default=str(uuid.uuid4())[:8])

    # ── Communication Type ───────────────────────────────────────
    print("\n[2/5] Communication Type")
    comm_type = _choice(
        "Select communication type:",
        ["HTTPS", "HTTP"],
        default="HTTPS",
    )

    internal_port = 443
    external_port = 334

    if comm_type == "HTTPS":
        print("\n  HTTPS/TLS Configuration")
        internal_port = int(_prompt("  Internal HTTPS Port", default="443"))
        external_port = int(_prompt("  External Port Mapping", default="334"))
        print(f"  ✓ mTLS enforced on port {internal_port} → external {external_port}")
    else:
        internal_port = int(_prompt("  HTTP Port", default="8080"))
        external_port = internal_port
        print("  ⚠ WARNING: HTTP mode is insecure. mTLS disabled.")

    # ── Network Configuration ────────────────────────────────────
    print("\n[3/5] Network Configuration")
    detected_ip = _detect_local_ip()
    print(f"  Detected LAN IP: {detected_ip}")

    ip_choice = _choice(
        "  IP configuration:",
        [f"Use detected IP ({detected_ip})", "Enter manually", "Bind to all interfaces (0.0.0.0)"],
        default=f"Use detected IP ({detected_ip})",
    )

    if "0.0.0.0" in ip_choice:
        lan_ip = "0.0.0.0"
    elif "manually" in ip_choice:
        lan_ip = _prompt("  Enter IP address", default=detected_ip)
    else:
        lan_ip = detected_ip

    allowed_networks_raw = _prompt(
        "  Allowed networks (comma-separated CIDRs, leave blank for any)",
        default=""
    )
    allowed_networks = [n.strip() for n in allowed_networks_raw.split(",") if n.strip()]

    trusted_peers_raw = _prompt(
        "  Trusted peer addresses (peer_id@host:port, comma-separated, leave blank for none)",
        default=""
    )
    trusted_peers = [p.strip() for p in trusted_peers_raw.split(",") if p.strip()]

    # ── Encryption Configuration ─────────────────────────────────
    print("\n[4/5] Encryption Configuration")
    file_enc = _choice(
        "  File encryption algorithm:",
        ["AES-256-GCM", "ChaCha20-Poly1305"],
        default="AES-256-GCM",
    )
    integrity = _choice(
        "  Integrity hash algorithm:",
        ["SHA-512", "SHA-256"],
        default="SHA-512",
    )
    mac = _choice(
        "  Message authentication:",
        ["HMAC-SHA-512", "HMAC-SHA-256"],
        default="HMAC-SHA-512",
    )

    # ── Storage Paths ────────────────────────────────────────────
    print("\n[5/5] Storage Paths")
    base_dir = _prompt("  Base data directory", default=".ztsftp")
    keys_dir   = os.path.join(base_dir, "keys")
    certs_dir  = os.path.join(base_dir, "certs")
    logs_dir   = os.path.join(base_dir, "logs")
    data_dir   = os.path.join(base_dir, "data")

    # ── Build & Save ─────────────────────────────────────────────
    mgr = ConfigManager(config_path)
    cfg = mgr.get_config()
    cfg.peer_id = peer_id
    cfg.keys_dir  = keys_dir
    cfg.certs_dir = certs_dir
    cfg.logs_dir  = logs_dir
    cfg.data_dir  = data_dir

    cfg.network = NetworkConfig(
        internal_port=internal_port,
        external_port=external_port,
        default_lan_ip=lan_ip,
        allowed_networks=allowed_networks,
        trusted_peers=trusted_peers,
    )
    cfg.encryption = EncryptionConfig(
        tls_version="TLSv1.3",
        file_encryption=file_enc,
        integrity=integrity,
        message_authentication=mac,
    )

    mgr.save()

    print("\n" + "═" * 60)
    print(f"  ✓ Peer ID         : {peer_id}")
    print(f"  ✓ Communication   : {comm_type}")
    print(f"  ✓ Bind IP         : {lan_ip}:{internal_port}")
    print(f"  ✓ File Encryption : {file_enc}")
    print(f"  ✓ Config saved to : {config_path}")
    print("═" * 60 + "\n")

    return mgr
