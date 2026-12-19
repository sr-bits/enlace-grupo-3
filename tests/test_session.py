"""Testes da sessão, incluindo os ensaios D4, D5 e D8 (chaves de teste, sem handshake)."""
import os
import pytest

from enlace.session import (
    HEADER_SIZE,
    KEY_SIZE,
    MAX_TEXT_SIZE,
    SESSION_ID_SIZE,
    TAG_SIZE,
    TYPE_CLOSE,
    TYPE_DATA,
    Session,
    SessionError,
    check_header,
    make_header,
    make_nonce,
)


def make_pair():
    key_1, key_2 = os.urandom(KEY_SIZE), os.urandom(KEY_SIZE)
    session_id = os.urandom(SESSION_ID_SIZE)
    return Session(key_1, key_2, session_id), Session(key_2, key_1, session_id)


def flip_last_byte(message):
    return message[:-1] + bytes([message[-1] ^ 1])


# Nonce e cabeçalho

def test_make_nonce():
    assert make_nonce(5) == bytes.fromhex("000000000000000000000005")


def test_make_header():
    assert make_header(TYPE_DATA, 5) == bytes.fromhex("01040000000000000005")


def test_check_header_accepts_expected():
    assert check_header(make_header(TYPE_DATA, 5), 5) == TYPE_DATA
    assert check_header(make_header(TYPE_CLOSE, 5), 5) == TYPE_CLOSE


@pytest.mark.parametrize("header", [
    make_header(TYPE_DATA, 4),                      # número já usado
    make_header(TYPE_DATA, 6),                      # número adiantado
    make_header(1, 5),                              # tipo do handshake
    bytes.fromhex("02040000000000000005"),          # outra versão
    b"\x01\x04",                                    # cabeçalho incompleto
])
def test_check_header_rejects(header):
    with pytest.raises(SessionError):
        check_header(header, 5)


# Criação da sessão

def test_session_rejects_invalid_parameters():
    key_1, key_2 = os.urandom(KEY_SIZE), os.urandom(KEY_SIZE)
    session_id = os.urandom(SESSION_ID_SIZE)
    with pytest.raises(SessionError):
        Session(b"curta", key_2, session_id)
    with pytest.raises(SessionError):
        Session(key_1, key_1, session_id)
    with pytest.raises(SessionError):
        Session(key_1, key_2, b"")


# Cifra e decifra

def test_both_directions():
    a, b = make_pair()
    assert b.decrypt(a.encrypt("olá")) == "olá"
    assert a.decrypt(b.encrypt("recebido")) == "recebido"


def test_message_format():
    a, _ = make_pair()
    message = a.encrypt("olá")
    assert message[:HEADER_SIZE] == make_header(TYPE_DATA, 0)
    assert len(message) == HEADER_SIZE + len("olá".encode()) + TAG_SIZE
    assert "olá".encode() not in message


def test_same_text_differs():
    a, _ = make_pair()
    assert a.encrypt("olá")[HEADER_SIZE:] != a.encrypt("olá")[HEADER_SIZE:]


def test_text_size_limit():
    a, b = make_pair()
    assert b.decrypt(a.encrypt("a" * MAX_TEXT_SIZE)) == "a" * MAX_TEXT_SIZE
    with pytest.raises(SessionError):
        a.encrypt("a" * (MAX_TEXT_SIZE + 1))


def test_rejects_invalid_size():
    _, b = make_pair()
    with pytest.raises(SessionError):
        b.decrypt(b"\x01\x04")
    with pytest.raises(SessionError):
        b.decrypt(bytes(HEADER_SIZE + TAG_SIZE + MAX_TEXT_SIZE + 1))


# D4: replay

def test_d4_replay():
    a, b = make_pair()
    message = a.encrypt("olá")
    assert b.decrypt(message) == "olá"
    with pytest.raises(SessionError, match="sequência"):
        b.decrypt(message)


# D5: adulteração

def test_d5_content_changed():
    a, b = make_pair()
    with pytest.raises(SessionError, match="Autenticação"):
        b.decrypt(flip_last_byte(a.encrypt("olá")))


def test_d5_header_type_changed():
    # DATA passa a CLOSE: o nonce é o mesmo, só o AAD deteta a alteração
    a, b = make_pair()
    message = a.encrypt("olá")
    with pytest.raises(SessionError, match="Autenticação"):
        b.decrypt(make_header(TYPE_CLOSE, 0) + message[HEADER_SIZE:])


def test_d5_header_number_changed():
    # a primeira mensagem é eliminada e a segunda passa a ter o número 0
    a, b = make_pair()
    a.encrypt("primeira")
    second = a.encrypt("segunda")
    with pytest.raises(SessionError, match="Autenticação"):
        b.decrypt(make_header(TYPE_DATA, 0) + second[HEADER_SIZE:])


def test_other_session_rejected():
    key_1, key_2 = os.urandom(KEY_SIZE), os.urandom(KEY_SIZE)
    a = Session(key_1, key_2, os.urandom(SESSION_ID_SIZE))
    b = Session(key_2, key_1, os.urandom(SESSION_ID_SIZE))
    with pytest.raises(SessionError, match="Autenticação"):
        b.decrypt(a.encrypt("olá"))


def test_reflected_message_rejected():
    a, _ = make_pair()
    with pytest.raises(SessionError, match="Autenticação"):
        a.decrypt(a.encrypt("olá"))


# D8: estado após rejeição

def test_d8_state_after_rejection():
    a, b = make_pair()
    message = a.encrypt("olá")
    with pytest.raises(SessionError):
        b.decrypt(flip_last_byte(message))
    assert b.decrypt(message) == "olá"
    assert b.decrypt(a.encrypt("segunda")) == "segunda"


# Encerramento

def test_close():
    a, b = make_pair()
    assert b.decrypt(a.close()) is None
    for session in (a, b):
        assert session._send_key == b"" and session._receive_key == b""
        with pytest.raises(SessionError, match="encerrada"):
            session.encrypt("olá")
        with pytest.raises(SessionError, match="encerrada"):
            session.close()


def test_forged_close_rejected():
    a, b = make_pair()
    with pytest.raises(SessionError, match="Autenticação"):
        b.decrypt(make_header(TYPE_CLOSE, 0) + bytes(TAG_SIZE))
    assert b.decrypt(a.encrypt("olá")) == "olá"

