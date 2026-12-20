"""Handshake do Enlace inspirado no SIGMA (RS2, RS3, RS7, RS9 e RS10).

O transporte envia e recebe uma mensagem inteira por vez, sem o prefixo de
tamanho. O no fornece a chave publica esperada e fecha a conexao se houver erro.
"""
import hmac
from collections.abc import Callable
from hashlib import sha256
from typing import NamedTuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from enlace import PROTOCOL_VERSION

cabecalho_inicio = bytes((PROTOCOL_VERSION, 1))    # HELLO
cabecalho_resposta = bytes((PROTOCOL_VERSION, 2))  # HELLO_REPLY
cabecalho_fim = bytes((PROTOCOL_VERSION, 3))       # FINISH
tamanho_apresentacao = 2 + 32 + 32  # Cabecalho, identidade e chave temporaria
tamanho_prova = 64 + 32             # Assinatura e HMAC
dominio = b"enlace/v1/"

Enviar = Callable[[bytes], None]
Receber = Callable[[], bytes]


class ErroHandshake(Exception):
    """Falha na validacao de uma mensagem ou de uma chave do outro lado."""


class ChavesSessao(NamedTuple):
    chave_envio: bytes
    chave_recebimento: bytes
    id_sessao: bytes

    # Evita mostrar as chaves ao imprimir o resultado.
    def __repr__(self) -> str:
        return f"ChavesSessao(id_sessao={self.id_sessao.hex()})"


# Confere o formato e a ordem das mensagens antes de ler os campos.
def _ler_mensagem(receber: Receber, cabecalho: bytes, tamanho: int) -> bytes:
    mensagem = receber()
    if not isinstance(mensagem, bytes) or len(mensagem) != tamanho:
        raise ErroHandshake("Formato ou tamanho de mensagem invalido.")
    if mensagem[:2] != cabecalho:
        raise ErroHandshake("Versao ou tipo de mensagem inesperado.")
    return mensagem


# Monta a parte publica do HELLO ou do HELLO_REPLY.
def _montar_apresentacao(
    cabecalho: bytes, identidade: Ed25519PrivateKey, temporaria: X25519PrivateKey
) -> bytes:
    chave_identidade = identidade.public_key().public_bytes_raw()
    chave_temporaria = temporaria.public_key().public_bytes_raw()
    return cabecalho + chave_identidade + chave_temporaria


# Confere a identidade esperada e calcula o segredo compartilhado com X25519.
def _obter_segredo(
    temporaria: X25519PrivateKey, mensagem: bytes, identidade_esperada: bytes
) -> bytes:
    try:
        if mensagem[2:34] != identidade_esperada:
            raise ErroHandshake("A chave publica difere da identidade esperada.")
        chave_remota = X25519PublicKey.from_public_bytes(mensagem[34:tamanho_apresentacao])
        segredo = temporaria.exchange(chave_remota)
    except ValueError:
        raise ErroHandshake("Chave temporaria invalida.") from None
    finally:
        del temporaria
    if segredo == bytes(32):
        raise ErroHandshake("Segredo compartilhado nulo.")
    return segredo


# Gera uma chave de 32 bytes para uma finalidade especifica.
def _derivar_chave(segredo: bytes, resumo: bytes, finalidade: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=resumo, info=dominio + finalidade
    ).derive(segredo)


# Confirma que quem enviou a assinatura tambem conhece o segredo.
def _calcular_confirmacao(
    segredo: bytes, papel: bytes, resumo: bytes, assinatura: bytes
) -> bytes:
    chave = _derivar_chave(segredo, resumo, b"confirm/" + papel)
    return hmac.digest(chave, resumo + assinatura, "sha256")


# Assina o historico da conversa e inclui a confirmacao da chave.
def _criar_prova(
    identidade: Ed25519PrivateKey, segredo: bytes, papel: bytes, historico: bytes
) -> bytes:
    resumo = sha256(historico).digest()
    assinatura = identidade.sign(dominio + b"sign/" + papel + resumo)
    return assinatura + _calcular_confirmacao(segredo, papel, resumo, assinatura)


# Valida a assinatura e a confirmacao antes de aceitar o outro participante.
def _validar_prova(
    identidade_esperada: bytes, segredo: bytes, papel: bytes, historico: bytes, prova: bytes
) -> None:
    resumo = sha256(historico).digest()
    assinatura, confirmacao = prova[:64], prova[64:]
    esperada = _calcular_confirmacao(segredo, papel, resumo, assinatura)
    del segredo
    chave_publica = Ed25519PublicKey.from_public_bytes(identidade_esperada)
    try:
        chave_publica.verify(assinatura, dominio + b"sign/" + papel + resumo)
    except InvalidSignature:
        raise ErroHandshake("Assinatura invalida.") from None
    if not hmac.compare_digest(confirmacao, esperada):
        raise ErroHandshake("Confirmacao de chave invalida.")


# A chave de envio de um lado e a chave de recebimento do outro.
def _gerar_chaves(segredo: bytes, historico: bytes, *, iniciador: bool) -> ChavesSessao:
    id_sessao = sha256(dominio + b"session/" + historico).digest()
    ida = _derivar_chave(segredo, id_sessao, b"data/i2r")
    volta = _derivar_chave(segredo, id_sessao, b"data/r2i")
    if iniciador:
        return ChavesSessao(ida, volta, id_sessao)
    return ChavesSessao(volta, ida, id_sessao)


# Envia HELLO, valida HELLO_REPLY e conclui a troca com FINISH.
def iniciar_handshake(
    identidade: Ed25519PrivateKey, identidade_esperada: bytes, enviar: Enviar, receber: Receber
) -> ChavesSessao:
    temporaria = X25519PrivateKey.generate()
    try:
        inicio = _montar_apresentacao(cabecalho_inicio, identidade, temporaria)
        enviar(inicio)
        resposta = _ler_mensagem(receber, cabecalho_resposta, tamanho_apresentacao + tamanho_prova)
        segredo = _obter_segredo(temporaria, resposta, identidade_esperada)
    finally:
        del temporaria

    try:
        apresentacao = resposta[:tamanho_apresentacao]
        prova = resposta[tamanho_apresentacao:]
        _validar_prova(identidade_esperada, segredo, b"R", inicio + apresentacao, prova)
        historico = inicio + resposta + cabecalho_fim
        prova_final = _criar_prova(identidade, segredo, b"I", historico)
        enviar(cabecalho_fim + prova_final)
        return _gerar_chaves(segredo, historico + prova_final, iniciador=True)
    finally:
        del segredo


# Responde ao HELLO e so entrega as chaves depois de validar FINISH.
def responder_handshake(
    identidade: Ed25519PrivateKey, identidade_esperada: bytes, enviar: Enviar, receber: Receber
) -> ChavesSessao:
    inicio = _ler_mensagem(receber, cabecalho_inicio, tamanho_apresentacao)
    temporaria = X25519PrivateKey.generate()
    try:
        apresentacao = _montar_apresentacao(cabecalho_resposta, identidade, temporaria)
        segredo = _obter_segredo(temporaria, inicio, identidade_esperada)
    finally:
        del temporaria

    try:
        prova = _criar_prova(identidade, segredo, b"R", inicio + apresentacao)
        resposta = apresentacao + prova
        enviar(resposta)
        fim = _ler_mensagem(receber, cabecalho_fim, len(cabecalho_fim) + tamanho_prova)
        historico = inicio + resposta + cabecalho_fim
        _validar_prova(identidade_esperada, segredo, b"I", historico, fim[2:])
        return _gerar_chaves(segredo, inicio + resposta + fim, iniciador=False)
    finally:
        del segredo
