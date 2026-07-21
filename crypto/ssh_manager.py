import os
import asyncssh
from pathlib import Path


class SSHManager:
    """Manages generation of SSH Host Keys and Peer Key Pairs."""

    def __init__(self, keys_dir: str = ".ztsftp/keys"):
        self.keys_dir = Path(keys_dir)
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.host_key_path = self.keys_dir / "ssh_host_ed25519_key"
        self.peer_key_path = self.keys_dir / "peer_ed25519_key"
        self.authorized_keys_path = self.keys_dir / "authorized_keys"

    def initialize_keys(self) -> None:
        """Generates required SSH keys if they do not exist."""
        
        # 1. Generate Server Host Key
        if not self.host_key_path.exists():
            print(f"Generating SSH Host Key at {self.host_key_path}")
            host_key = asyncssh.generate_private_key('ssh-ed25519')
            host_key.write_private_key(self.host_key_path)
            host_key.write_public_key(self.host_key_path.with_suffix('.pub'))

        # 2. Generate Peer Client Key Pair
        if not self.peer_key_path.exists():
            print(f"Generating SSH Peer Key at {self.peer_key_path}")
            peer_key = asyncssh.generate_private_key('ssh-ed25519')
            peer_key.write_private_key(self.peer_key_path)
            peer_key.write_public_key(self.peer_key_path.with_suffix('.pub'))
            
            # For this simple P2P model, we authorize ourselves (or the public keys we receive out-of-band/via wizard)
            # In a real scenario, the setup wizard would exchange pub keys and append to authorized_keys
            if not self.authorized_keys_path.exists():
                with open(self.authorized_keys_path, "w") as f:
                    with open(self.peer_key_path.with_suffix('.pub'), "r") as pub:
                        f.write(pub.read())

    def get_host_key(self) -> asyncssh.SSHKey:
        return asyncssh.read_private_key(self.host_key_path)

    def get_peer_key(self) -> asyncssh.SSHKey:
        return asyncssh.read_private_key(self.peer_key_path)
    
    def get_authorized_keys(self) -> list:
        if not self.authorized_keys_path.exists():
            return []
        # Read all public keys from an authorized_keys file
        keys = []
        with open(self.authorized_keys_path, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    try:
                        keys.append(asyncssh.import_public_key(line))
                    except Exception:
                        pass
        return keys
