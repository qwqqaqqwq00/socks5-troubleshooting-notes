from __future__ import annotations


class NioSocksError(Exception):
    pass


class MethodNegotiationFailed(NioSocksError):
    def __init__(self, message: str, method_byte: int):
        super().__init__(message)
        self.method_byte = method_byte


class AuthFailed(NioSocksError):
    def __init__(self, message: str, status_byte: int):
        super().__init__(message)
        self.status_byte = status_byte


class ReplyRejected(NioSocksError):
    def __init__(self, message: str, reply: bytes):
        super().__init__(message)
        self.reply = reply


class ConnectivityFailed(NioSocksError):
    pass