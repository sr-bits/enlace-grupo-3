"""Testes em memoria do handshake e da renovacao de chaves para o D2."""
from concurrent.futures import ThreadPoolExecutor
from queue import Queue

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from enlace import session as modulo_sessao
from enlace.handshake import ChavesSessao, iniciar_handshake, responder_handshake


# Usa duas filas no lugar da rede para mostrar a troca das tres mensagens.
def _conectar(
    joao: Ed25519PrivateKey, henrique: Ed25519PrivateKey
) -> tuple[ChavesSessao, ChavesSessao]:
    para_joao = Queue()
    para_henrique = Queue()
    publica_joao = joao.public_key().public_bytes_raw()
    publica_henrique = henrique.public_key().public_bytes_raw()

    with ThreadPoolExecutor(max_workers=1) as executor:
        resposta = executor.submit(
            responder_handshake, henrique, publica_joao,
            para_joao.put, lambda: para_henrique.get(timeout=5),
        )
        chaves_joao = iniciar_handshake(
            joao, publica_henrique, para_henrique.put, lambda: para_joao.get(timeout=5)
        )
        return chaves_joao, resposta.result()


# Confere o tamanho dos campos, o ID comum e as chaves de cada sentido.
def test_acordo_de_chaves():
    joao = Ed25519PrivateKey.generate()
    henrique = Ed25519PrivateKey.generate()
    chaves_joao, chaves_henrique = _conectar(joao, henrique)

    assert all(len(campo) == 32 for campo in chaves_joao)
    assert chaves_joao.id_sessao == chaves_henrique.id_sessao
    assert chaves_joao.chave_envio != chaves_joao.chave_recebimento
    assert chaves_joao.chave_envio == chaves_henrique.chave_recebimento
    assert chaves_henrique.chave_envio == chaves_joao.chave_recebimento


# Repete o handshake com as mesmas identidades e verifica a troca das chaves.
def test_d2_renovacao_de_chaves():
    joao = Ed25519PrivateKey.generate()
    henrique = Ed25519PrivateKey.generate()
    primeira, _ = _conectar(joao, henrique)
    segunda, _ = _conectar(joao, henrique)

    assert primeira.id_sessao != segunda.id_sessao
    chaves_anteriores = {primeira.chave_envio, primeira.chave_recebimento}
    assert segunda.chave_envio not in chaves_anteriores
    assert segunda.chave_recebimento not in chaves_anteriores


# Usa a classe do Tomas para trocar mensagens e encerrar cada sessao.
@pytest.mark.skipif(
    not hasattr(modulo_sessao, "Session"),
    reason="A classe Session de dev/tomas ainda nao foi integrada.",
)
def test_d2_troca_de_mensagens_e_encerramento():
    joao = Ed25519PrivateKey.generate()
    henrique = Ed25519PrivateKey.generate()
    for _ in range(2):
        chaves_joao, chaves_henrique = _conectar(joao, henrique)
        sessao_joao = modulo_sessao.Session(*chaves_joao)
        sessao_henrique = modulo_sessao.Session(*chaves_henrique)
        del chaves_joao, chaves_henrique

        assert sessao_henrique.decrypt(sessao_joao.encrypt("Oi, Henrique!")) == "Oi, Henrique!"
        assert sessao_joao.decrypt(sessao_henrique.encrypt("Oi, Joao!")) == "Oi, Joao!"
        assert sessao_henrique.decrypt(sessao_joao.close()) is None
        for sessao in (sessao_joao, sessao_henrique):
            with pytest.raises(modulo_sessao.SessionError):
                sessao.encrypt("Sessao encerrada")
