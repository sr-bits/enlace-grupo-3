"""Confirma que a biblioteca instalada fornece todas as primitivas escolhidas."""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def test_primitives_available():
    sk = Ed25519PrivateKey.generate()
    sk.public_key().verify(sk.sign(b"m"), b"m")
    a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    ss = a.exchange(b.public_key())
    assert ss == b.exchange(a.public_key())
    k = HKDF(hashes.SHA256(), 32, salt=None, info=b"enlace/test").derive(ss)
    ct = ChaCha20Poly1305(k).encrypt(b"\x00" * 12, b"ola", b"aad")
    assert ChaCha20Poly1305(k).decrypt(b"\x00" * 12, ct, b"aad") == b"ola"
    kdf = Argon2id(salt=os.urandom(16), length=32, iterations=1, lanes=1, memory_cost=8 * 1024)
    assert len(kdf.derive(b"pw")) == 32
