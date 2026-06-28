"""niosocks_client — raw asyncio SOCKS5 client with strict reply validation."""

from .client import NioSocksClient, open_connection
from .connectivity import connectivity_check
from .errors import (
    NioSocksError,
    MethodNegotiationFailed,
    AuthFailed,
    ReplyRejected,
    ConnectivityFailed,
)

__all__ = [
    "NioSocksClient",
    "open_connection",
    "connectivity_check",
    "NioSocksError",
    "MethodNegotiationFailed",
    "AuthFailed",
    "ReplyRejected",
    "ConnectivityFailed",
]