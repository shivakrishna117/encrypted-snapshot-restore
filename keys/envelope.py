"""Envelope keys, manifest signing and the version store (the control plane's key handling).

Each snapshot gets a fresh 32-byte DEK (made by `snaptool encrypt`). `seal` wraps it with the tenant
KEK, writes the wrapped key into the manifest, deletes the plain key file and signs the manifest.
At restore, `open_dek` checks the signature and unwraps the DEK, which is then handed to the handler
over a pipe, so the plain DEK never touches disk.

KEK backends (same algorithm, RSA-OAEP-256):
  azure  RSA key in Azure Key Vault; wrap/unwrap happen inside the vault, the KEK never leaves it.
         Needs ~/fc/ss/keys/kv.json (written by scripts/azure_kv_setup.sh) and `az login`, or on the
         Azure VM SS_AZ_CRED=msi (its managed identity, Key Vault Crypto User on this vault only).
  local  RSA-2048 key in ~/fc/ss/keys/local_kek.pem, for offline development and tests.

VM state: Firecracker's vm.snap (vCPU registers, device state) is sealed too, as <snap>/state.enc:
AES-256-GCM under the same DEK, nonce = snapshot_id[0..4] || 0xFF*8 (page nonces use a page index
there, which is never 2^64-1), AAD = "vmstate" || snapshot_id || version. `open_state` returns the
plain bytes only if the tag checks out, so a storage tamperer cannot edit registers or device state.

Version store: the latest sealed version per function name. Restores pass it to the handler as
--min-version, so an older (validly signed) snapshot is refused: rollback protection.
"""
import base64
import json
import os
import subprocess
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEYS = Path.home() / "fc" / "ss" / "keys"
SNAPTOOL = Path.home() / "ss-target" / "release" / "snaptool"
SIGNING_KEY = KEYS / "signing.key"
SIGNING_PUB = KEYS / "signing.pub"
VERSIONS = KEYS / "versions.json"
WRAP_ALG = "RSA-OAEP-256"
STATE_FILE = "state.enc"


class LocalKEK:
    def __init__(self, path=KEYS / "local_kek.pem"):
        if not path.exists():
            KEYS.mkdir(parents=True, exist_ok=True)
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
            path.chmod(0o600)
        self._key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        self.key_id = f"local:{path}"
        self._pad = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

    def wrap(self, dek):
        return self.key_id, self._key.public_key().encrypt(dek, self._pad)

    def unwrap(self, key_id, blob):
        if key_id != self.key_id:
            raise ValueError(f"snapshot was wrapped by {key_id}, not {self.key_id}")
        return self._key.decrypt(blob, self._pad)


class AzureKEK:
    def __init__(self, cfg_path=KEYS / "kv.json"):
        from azure.identity import AzureCliCredential, ManagedIdentityCredential
        self.cfg = json.loads(cfg_path.read_text())
        self.key_id = self.cfg["key_id"]
        self._cred = ManagedIdentityCredential() if os.environ.get("SS_AZ_CRED") == "msi" else AzureCliCredential()
        self._clients = {}

    def _client(self, key_id):
        from azure.keyvault.keys.crypto import CryptographyClient
        if key_id not in self._clients:
            self._clients[key_id] = CryptographyClient(key_id, self._cred)
        return self._clients[key_id]

    def wrap(self, dek):
        from azure.keyvault.keys.crypto import KeyWrapAlgorithm
        r = self._client(self.key_id).wrap_key(KeyWrapAlgorithm.rsa_oaep_256, dek)
        return r.key_id, r.encrypted_key

    def unwrap(self, key_id, blob):
        from azure.keyvault.keys.crypto import KeyWrapAlgorithm
        return self._client(key_id).unwrap_key(KeyWrapAlgorithm.rsa_oaep_256, blob).key


def get_kek(backend):
    return {"local": LocalKEK, "azure": AzureKEK}[backend]()


def ensure_signing_key():
    if not SIGNING_KEY.exists():
        subprocess.run([str(SNAPTOOL), "keygen", str(KEYS)], check=True)


def sign(snap_dir):
    ensure_signing_key()
    subprocess.run([str(SNAPTOOL), "sign", str(snap_dir), "--signing-key", str(SIGNING_KEY)], check=True)


def verified_manifest(snap_dir):
    """Parses manifest.json only after its Ed25519 signature checks out."""
    data = (Path(snap_dir) / "manifest.json").read_bytes()
    sig = (Path(snap_dir) / "manifest.sig").read_bytes()
    try:
        Ed25519PublicKey.from_public_bytes(SIGNING_PUB.read_bytes()).verify(sig, data)
    except InvalidSignature:
        raise ValueError("manifest signature is invalid") from None
    return json.loads(data)


def _state_params(manifest):
    sid = bytes.fromhex(manifest["snapshot_id"])
    return sid[:4] + b"\xff" * 8, b"vmstate" + sid + int(manifest["version"]).to_bytes(8, "big")


def open_state(snap_dir, manifest, dek):
    """Decrypts + authenticates <snap_dir>/state.enc (the VM state file). `manifest` must be verified."""
    nonce, aad = _state_params(manifest)
    try:
        return AESGCM(dek).decrypt(nonce, (Path(snap_dir) / STATE_FILE).read_bytes(), aad)
    except InvalidTag:
        raise ValueError("vm state failed authentication") from None


def seal(snap_dir, kek, state=None):
    """Wraps <snap_dir>/dek.bin with the KEK, records it in the manifest, removes the plain key, signs.
    state: Firecracker's vm.snap; sealed under the DEK as <snap_dir>/state.enc."""
    snap_dir = Path(snap_dir)
    dek_path = snap_dir / "dek.bin"
    dek = dek_path.read_bytes()
    key_id, wrapped = kek.wrap(dek)
    manifest = json.loads((snap_dir / "manifest.json").read_text())
    manifest.update(wrapped_dek=base64.b64encode(wrapped).decode(), kek_id=key_id, wrap_alg=WRAP_ALG)
    if state is not None:
        nonce, aad = _state_params(manifest)
        (snap_dir / STATE_FILE).write_bytes(AESGCM(dek).encrypt(nonce, Path(state).read_bytes(), aad))
        manifest["state_file"] = STATE_FILE
    (snap_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    # Overwrite before unlinking (best effort; the snapshot's filesystem may keep old blocks).
    with open(dek_path, "r+b") as fh:
        fh.write(os.urandom(len(dek)))
        fh.flush()
        os.fsync(fh.fileno())
    dek_path.unlink()
    sign(snap_dir)
    return manifest


def open_dek(snap_dir, kek):
    """Verifies the manifest signature, then unwraps the DEK. Returns (manifest, dek)."""
    manifest = verified_manifest(snap_dir)
    if manifest.get("wrap_alg") != WRAP_ALG:
        raise ValueError(f"unsupported wrap algorithm {manifest.get('wrap_alg')}")
    dek = kek.unwrap(manifest["kek_id"], base64.b64decode(manifest["wrapped_dek"]))
    return manifest, dek


def rewrap(snap_dir, old_kek, new_kek):
    """Key rotation: re-wraps the snapshot's DEK under a new KEK and re-signs the manifest. Only the 32-byte
    wrapped key changes; the encrypted memory, tags, VM state and Merkle root stay byte-for-byte the same,
    so rotating a tenant's KEK costs one unwrap + one wrap per snapshot, independent of snapshot size."""
    snap_dir = Path(snap_dir)
    manifest, dek = open_dek(snap_dir, old_kek)
    key_id, wrapped = new_kek.wrap(dek)
    manifest.update(wrapped_dek=base64.b64encode(wrapped).decode(), kek_id=key_id)
    (snap_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    sign(snap_dir)
    return manifest


def current_version(name):
    return _versions().get(name, 0)


def commit_version(name, version):
    v = _versions()
    if version <= v.get(name, 0):
        raise ValueError(f"version {version} of {name} is not newer than {v.get(name, 0)}")
    v[name] = version
    KEYS.mkdir(parents=True, exist_ok=True)
    VERSIONS.write_text(json.dumps(v, indent=2))


def _versions():
    return json.loads(VERSIONS.read_text()) if VERSIONS.exists() else {}
