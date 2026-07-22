"""Investigator-key signing for audit log entries and the seal.

A hash chain alone (see Case.verify_audit_chain) stops silent
single-entry edits, but not a full rewrite-and-recompute: anyone with
write access to case.json can edit an entry AND fix up every hash after
it, and the chain still verifies internally. Signing each entry with an
investigator's private key closes that gap, forging a valid signature
needs the private key, which this module deliberately never writes
anywhere under a case folder.

The private key lives wherever the caller points key_dir (their own
machine, not the case directory), unencrypted PEM for now. That's a
known gap: a TPM- or DPAPI-backed key would protect the key at rest too,
this only guarantees an attacker with case.json can't forge signatures
without ALSO having a copy of the investigator's key file, not that the
key file itself is hardened. Worth revisiting, see README Roadmap.
"""
from __future__ import annotations

import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PRIVATE_KEY_SUFFIX = ".key.pem"
PUBLIC_KEY_SUFFIX = ".pub.pem"


def _slugify(investigator: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", investigator.strip()).strip("_")
    return slug or "investigator"


def generate_investigator_key(key_dir: Path, investigator: str) -> tuple[Path, Path]:
    """Generates a new Ed25519 keypair for investigator under key_dir.
    Returns (private_key_path, public_key_path). Refuses to overwrite an
    existing private key, generating a new one would orphan whatever was
    signed with the old one.
    """
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)

    slug = _slugify(investigator)
    private_path = key_dir / f"{slug}{PRIVATE_KEY_SUFFIX}"
    public_path = key_dir / f"{slug}{PUBLIC_KEY_SUFFIX}"

    if private_path.exists():
        raise FileExistsError(
            f"{private_path} already exists, refusing to overwrite an investigator's signing key."
        )

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_path.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    private_path.chmod(0o600)

    public_path.write_bytes(public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

    return private_path, public_path


def load_private_key(path: Path) -> Ed25519PrivateKey:
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def load_public_key(path: Path) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(Path(path).read_bytes())


def public_key_to_pem(public_key: Ed25519PublicKey) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def public_key_from_pem(pem_text: str) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(pem_text.encode("ascii"))


def sign(private_key: Ed25519PrivateKey, data: bytes) -> str:
    return private_key.sign(data).hex()


def verify(public_key: Ed25519PublicKey, data: bytes, signature_hex: str) -> bool:
    try:
        public_key.verify(bytes.fromhex(signature_hex), data)
        return True
    except (InvalidSignature, ValueError):
        return False
