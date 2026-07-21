import os
from datetime import datetime, timedelta, timezone
from typing import Tuple, Dict, Any
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend


class CertificateManager:
    """Manages generation, storage, and validation of CA and Peer certificates."""

    def __init__(self, certs_dir: str = ".ztsftp/certs"):
        self.certs_dir = certs_dir
        os.makedirs(self.certs_dir, exist_ok=True)
        self.ca_key_path = os.path.join(self.certs_dir, "ca_key.pem")
        self.ca_cert_path = os.path.join(self.certs_dir, "ca_cert.pem")
        self.peer_key_path = os.path.join(self.certs_dir, "peer_key.pem")
        self.peer_cert_path = os.path.join(self.certs_dir, "peer_cert.pem")

    def initialize_ca(self) -> None:
        """Generates a new Root CA if it doesn't exist."""
        if os.path.exists(self.ca_key_path) and os.path.exists(self.ca_cert_path):
            return

        # Generate Private Key (RSA 4096 for CA)
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend()
        )

        # Generate Self-Signed CA Certificate
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Zero Trust P2P Network"),
            x509.NameAttribute(NameOID.COMMON_NAME, "ZTSFTP Root CA"),
        ])

        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.now(timezone.utc)
        ).not_valid_after(
            datetime.now(timezone.utc) + timedelta(days=3650) # 10 years for Root CA
        ).add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True,
        ).add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False),
            critical=True
        ).sign(private_key, hashes.SHA256(), default_backend())

        self._save_key(private_key, self.ca_key_path)
        self._save_cert(cert, self.ca_cert_path)

    def generate_peer_certificate(self, peer_id: str) -> None:
        """Generates a peer certificate signed by the Root CA."""
        if not os.path.exists(self.ca_key_path) or not os.path.exists(self.ca_cert_path):
            raise RuntimeError("CA must be initialized before generating peer certs.")

        if os.path.exists(self.peer_key_path) and os.path.exists(self.peer_cert_path):
            return

        ca_key = self._load_key(self.ca_key_path)
        ca_cert = self._load_cert(self.ca_cert_path)

        # Generate Ed25519 for Peer Identity (faster, more modern)
        peer_key = ed25519.Ed25519PrivateKey.generate()

        subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Zero Trust P2P Network"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"ZTSFTP-Peer-{peer_id}"),
        ])

        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            ca_cert.subject
        ).public_key(
            peer_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.now(timezone.utc)
        ).not_valid_after(
            datetime.now(timezone.utc) + timedelta(days=90) # 90-day rotation policy
        ).add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True,
        ).add_extension(
             x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True, data_encipherment=False, key_agreement=True, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False),
            critical=True
        ).sign(ca_key, hashes.SHA256(), default_backend())

        self._save_key(peer_key, self.peer_key_path)
        self._save_cert(cert, self.peer_cert_path)

    def _save_key(self, key, path: str):
        with open(path, "wb") as f:
            f.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))

    def _save_cert(self, cert, path: str):
         with open(path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))

    def _load_key(self, path: str):
         with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())

    def _load_cert(self, path: str):
        with open(path, "rb") as f:
            return x509.load_pem_x509_certificate(f.read(), default_backend())
