"""Sessão estabelecida (RS1, RS4, RS8, RS9, RS11).

TODO: ChaCha20-Poly1305 com nonce = 0^32 || seq, cabeçalho como AAD,
seq estritamente sequencial, estado só muda após validação, CLOSE apaga chaves.
"""
import struct
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from enlace import PROTOCOL_VERSION

TYPE_DATA = 4           # mensagem de texto
TYPE_CLOSE = 5          # fim da conversa
HEADER_FORMAT = ">BBQ"  # versão (1 byte), tipo (1 byte), número (8 bytes)
HEADER_SIZE = struct.calcsize(HEADER_FORMAT) # 10 bytes
KEY_SIZE = 32 # bytes
SESSION_ID_SIZE = 32 # bytes
TAG_SIZE = 16
MAX_TEXT_SIZE = 4096 # bytes ( A validar )
MIN_MESSAGE_SIZE = HEADER_SIZE + TAG_SIZE
MAX_MESSAGE_SIZE = MIN_MESSAGE_SIZE + MAX_TEXT_SIZE

class SessionError(Exception):
    """Mensagens de recusa ou sessão fechada."""


def make_nonce(number: int) -> bytes:
    """Cria o nonce da mensagem (12 B, big-endian).

    Formato: 0x00000000 (4 B) || número de sequência (8 B).
    O número não se repete na mesma direção, logo o par chave/nonce é único (RS8).
    """
    return bytes(4) + struct.pack(">Q", number)


def make_header(message_type: int, number: int) -> bytes:
    """Cria o cabeçalho da mensagem (10 B, big-endian).

    Formato: versão (1 B) || tipo (1 B) || número de sequência (8 B).
    Transmitido em claro e autenticado como AAD (RS5).
    """
    return struct.pack(HEADER_FORMAT, PROTOCOL_VERSION, message_type, number)

def check_header(header: bytes, expected_number: int) -> int:
    """Valida um cabeçalho recebido e devolve o tipo da mensagem (RS4, RS12).

    Não garante autenticidade: essa só é confirmada na decifra.

    Raises:
        SessionError: se alguma verificação falhar.
    """
    if len(header) != HEADER_SIZE:
        raise SessionError(f"Cabeçalho inválido: esperados {HEADER_SIZE} bytes, recebidos {len(header)}.")
    version, message_type, number = struct.unpack(HEADER_FORMAT, header)
    if version != PROTOCOL_VERSION:
        raise SessionError(f"Versão do protocolo não suportada: {version}.")
    if message_type != TYPE_DATA and message_type != TYPE_CLOSE:
        raise SessionError(f"Tipo de mensagem não suportado: {message_type}.")
    if number != expected_number:
        raise SessionError(f"Número de sequência inválido: esperado {expected_number}, recebido {number}.")
    return message_type



class Session:
    """Estado de uma sessão: uma chave e um contador A -> B e B -> A (RS7)"""
    def __init__(self, send_key: bytes, receive_key: bytes, session_id: bytes)-> None:

       
       if len(send_key) != KEY_SIZE or len(receive_key) != KEY_SIZE:
           raise SessionError(f"Chave inválida: esperados {KEY_SIZE} bytes.")
       if send_key == receive_key:
            raise SessionError("Conflito de chaves: envio e receção têm de ser diferentes.")
       if len(session_id) != SESSION_ID_SIZE:
           raise SessionError(f"Id da sessão inválido: esperados {SESSION_ID_SIZE} bytes")
       
       self._send_key = send_key
       self._receive_key = receive_key
       self._session_id = session_id
       self._send_number = 0
       self._receive_number = 0
       self._is_open = True

    def encrypt(self, text: str) -> bytes:
        """Cifra e autentica uma mensagem (RS1, RS5, RS10).

        Formato: cabeçalho (10 B) || texto cifrado || tag (16 B).
        AAD: cabeçalho || session_id.
        """
        if not self._is_open:
            raise SessionError("Sessão encerrada.")
        data = text.encode("utf-8")
        if len(data) > MAX_TEXT_SIZE:
            raise SessionError(f"Tamanho da mensagem excedido: máximo {MAX_TEXT_SIZE} bytes, recebidos {len(data)}.")

        header = make_header(TYPE_DATA, self._send_number)
        nonce = make_nonce(self._send_number)
        self._send_number += 1  # antes de cifrar: em caso de falha, o nonce não é reutilizado

        cipher = ChaCha20Poly1305(self._send_key)
        cipher_text = cipher.encrypt(nonce, data, header + self._session_id)
        return header + cipher_text



    def decrypt(self, message):
        pass

    def close(self):
        pass
