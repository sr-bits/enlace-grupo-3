"""Formato das mensagens (RS5, RS12).

Frame: comprimento (4 B, big-endian) || versão (1 B) || tipo (1 B) || corpo.
TODO: tipos HELLO, HELLO_REPLY, FINISH, DATA, CLOSE e validação estrita.
"""
