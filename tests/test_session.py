import os

import pytest

from enlace.session import (
    HEADER_SIZE,
    KEY_SIZE,
    MAX_TEXT_SIZE,
    TYPE_CLOSE,
    TYPE_DATA,
    Session,
    SessionError,
    check_header,
    make_header,
    make_nonce,
)


def test_make_nonce():
    assert make_nonce(5) == bytes.fromhex("000000000000000000000005")


def test_make_header():
    assert make_header(TYPE_DATA, 5) == bytes.fromhex("01040000000000000005")


def test_check_header_accepts_expected():
    assert check_header(make_header(TYPE_DATA, 5), 5) == TYPE_DATA
    assert check_header(make_header(TYPE_CLOSE, 5), 5) == TYPE_CLOSE


def test_check_header_rejects_repeated():
    with pytest.raises(SessionError):
        check_header(make_header(TYPE_DATA, 4), 5)


def test_check_header_rejects_unknown_type():
    with pytest.raises(SessionError):
        check_header(make_header(9, 5), 5)


def test_check_header_rejects_wrong_version():
    with pytest.raises(SessionError):
        check_header(bytes.fromhex("02040000000000000005"), 5)


def test_check_header_rejects_wrong_size():
    with pytest.raises(SessionError):
        check_header(b"\x01\x04", 5)


def make_session():
    return Session(os.urandom(KEY_SIZE), os.urandom(KEY_SIZE), os.urandom(16))


def test_encrypt_format():
    message = make_session().encrypt("olá")
    assert message[:HEADER_SIZE] == make_header(TYPE_DATA, 0)
    assert len(message) == HEADER_SIZE + len("olá".encode()) + 16


def test_encrypt_same_text_differs():
    session = make_session()
    first = session.encrypt("olá")
    second = session.encrypt("olá")
    assert first[HEADER_SIZE:] != second[HEADER_SIZE:]
    assert second[:HEADER_SIZE] == make_header(TYPE_DATA, 1)


def test_encrypt_rejects_long_text():
    with pytest.raises(SessionError):
        make_session().encrypt("a" * (MAX_TEXT_SIZE + 1))


def test_session_rejects_wrong_key_size():
    with pytest.raises(SessionError):
        Session(b"curta", os.urandom(KEY_SIZE), os.urandom(16))