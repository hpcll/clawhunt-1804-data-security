"""Field-level encryption interface.

DEMO CIPHER NOTICE
------------------
Python's standard library ships no AES-GCM, so this prototype uses an
encrypt-then-MAC construction built from HMAC-SHA256 (keystream in
counter mode + independent MAC key) purely to demonstrate the interface,
key separation and rotation semantics. It is NOT a substitute for
AES-256-GCM / SM4 in production.

The public interface (`Cipher.encrypt_field` / `decrypt_field`, key ids,
rotation) is exactly what the production implementation keeps when the
internals are swapped for AES-256-GCM behind a KMS adapter
(local file / HashiCorp Vault / cloud KMS). Ciphertext format:

    v1.<key_id>.<nonce_b64>.<ciphertext_b64>.<mac_b64>
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class DecryptionError(Exception):
    """Raised when ciphertext is malformed or authentication fails."""


class KeyRing:
    """Holds versioned keys; supports rotation while old data stays readable."""

    def __init__(self) -> None:
        self._keys: dict[str, bytes] = {}
        self._active: str | None = None
        self._counter = 0
        self.rotate()

    def rotate(self) -> str:
        """Add a fresh key and make it active. Old keys are retained."""
        self._counter += 1
        key_id = f"k{self._counter}"
        self._keys[key_id] = secrets.token_bytes(32)
        self._active = key_id
        return key_id

    @property
    def active_key_id(self) -> str:
        assert self._active is not None
        return self._active

    def key(self, key_id: str) -> bytes:
        try:
            return self._keys[key_id]
        except KeyError as exc:
            raise DecryptionError(f"unknown key id: {key_id}") from exc

    def key_ids(self) -> list[str]:
        return sorted(self._keys)


class Cipher:
    """Encrypt-then-MAC demo cipher behind the production interface."""

    def __init__(self, keyring: KeyRing | None = None) -> None:
        self.keyring = keyring or KeyRing()

    # -- internals ---------------------------------------------------------
    @staticmethod
    def _subkeys(master: bytes) -> tuple[bytes, bytes]:
        enc = hmac.new(master, b"enc", hashlib.sha256).digest()
        mac = hmac.new(master, b"mac", hashlib.sha256).digest()
        return enc, mac

    @staticmethod
    def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            out += hmac.new(
                enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256
            ).digest()
            counter += 1
        return bytes(out[:length])

    # -- public interface --------------------------------------------------
    def encrypt_field(self, plaintext: str) -> str:
        key_id = self.keyring.active_key_id
        enc_key, mac_key = self._subkeys(self.keyring.key(key_id))
        nonce = secrets.token_bytes(16)
        data = plaintext.encode("utf-8")
        stream = self._keystream(enc_key, nonce, len(data))
        ciphertext = bytes(a ^ b for a, b in zip(data, stream))
        tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
        return ".".join(["v1", key_id, _b64(nonce), _b64(ciphertext), _b64(tag)])

    def decrypt_field(self, token: str) -> str:
        try:
            version, key_id, nonce_b64, ct_b64, tag_b64 = token.split(".")
        except ValueError as exc:
            raise DecryptionError("malformed ciphertext") from exc
        if version != "v1":
            raise DecryptionError(f"unsupported version: {version}")
        enc_key, mac_key = self._subkeys(self.keyring.key(key_id))
        nonce, ciphertext, tag = _unb64(nonce_b64), _unb64(ct_b64), _unb64(tag_b64)
        expected = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, tag):
            raise DecryptionError("authentication failed (tampered ciphertext)")
        stream = self._keystream(enc_key, nonce, len(ciphertext))
        return bytes(a ^ b for a, b in zip(ciphertext, stream)).decode("utf-8")
