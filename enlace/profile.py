"""Perfil local protegido por palavra-passe (RF2, RS6).

Formato previsto: cabeçalho em claro {versão, parâmetros Argon2id, sal, nonce}
usado como AAD, e corpo cifrado com ChaCha20-Poly1305.
TODO: criar, abrir e gravar perfil.
"""
