"""Enlace - mensageiro P2P seguro.

Módulos (ver docs/arquitetura.md):
    identity   identidade Ed25519 de longa duração (RF1)
    profile    perfil cifrado com Argon2id + ChaCha20-Poly1305 (RF2, RS6)
    trust      TOFU, número de segurança, mudança de chave (RF4, RF5, RF7)
    wire       formato e (de)serialização das mensagens (RS5, RS12)
    handshake  acordo de chaves efémero autenticado (RS2, RS3, RS7, RS10)
    session    cifra das mensagens, nonces, anti-replay (RS1, RS4, RS8, RS9, RS11)
    bootstrap  nó de arranque: anúncio e descoberta de endereços (RF3)
    node       processo de um nó: rede + GUI (RF6, RF8)
"""

PROTOCOL_VERSION = 1
