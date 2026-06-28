from __future__ import annotations

import asyncio
import socket
import ssl
from typing import Optional, Tuple

from .errors import AuthFailed, MethodNegotiationFailed, ReplyRejected
from .framing import (
    METHOD_NO_AUTH,
    METHOD_USER_PASS,
    decode_auth_response,
    decode_connect_reply,
    decode_method_response,
    encode_auth_request,
    encode_connect_request,
    encode_greeting,
    is_success_reply,
)


async def _set_tcp_nodelay(sock: socket.socket) -> None:
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


async def _set_keepalive(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)


async def _read_exactly(reader: asyncio.StreamReader, n: int) -> bytes:
    return await reader.readexactly(n)


class NioSocksClient:
    """Raw asyncio SOCKS5 client. No third-party SOCKS library.

    Critical design properties (Scenario-1 and Scenario-2 fixes):
      - TCP_NODELAY is set immediately after connect, before any byte is written.
      - Every SOCKS5 read uses readexactly() — never read() with a fixed buffer.
      - Method offer is restricted to the standard set {0x00, 0x02}; 0x23 is never sent.
      - Connect reply is strictly validated: reply[0]==0x05 AND reply[1]==0x00.
      - Optionally wraps the transport in TLS for talking to a TLS-fronted channel.
    """

    SUPPORTED_METHODS = (METHOD_NO_AUTH, METHOD_USER_PASS)

    def __init__(
        self,
        proxy_host: str,
        proxy_port: int,
        *,
        username: Optional[str] = None,
        password: Optional[str] = None,
        idle_timeout: float = 60.0,
        tls: bool = False,
        tls_server_name: Optional[str] = None,
        tls_insecure: bool = False,
        tls_cafile: Optional[str] = None,
    ):
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.username = username
        self.password = password
        self.idle_timeout = idle_timeout
        self.tls = tls
        self.tls_server_name = tls_server_name or proxy_host
        self.tls_insecure = tls_insecure
        self.tls_cafile = tls_cafile
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._negotiated_method: Optional[int] = None

    @property
    def socket(self) -> Optional[socket.socket]:
        if self._writer is None:
            return None
        sock = self._writer.get_extra_info("socket")
        return sock

    async def connect(self) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(False)
        await _set_tcp_nodelay(sock)
        await _set_keepalive(sock)
        try:
            loop = asyncio.get_running_loop()
            await loop.sock_connect(sock, (self.proxy_host, self.proxy_port))
            if self.tls:
                ssl_ctx = ssl.create_default_context(cafile=self.tls_cafile)
                if self.tls_insecure:
                    ssl_ctx.check_hostname = False
                    ssl_ctx.verify_mode = ssl.CERT_NONE
                reader, writer = await asyncio.open_connection(
                    sock=sock, ssl=ssl_ctx, server_hostname=self.tls_server_name
                )
            else:
                reader, writer = await asyncio.open_connection(sock=sock)
        except BaseException:
            sock.close()
            raise

        self._reader = reader
        self._writer = writer
        try:
            await self._negotiate(reader, writer)
            return reader, writer
        except BaseException:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise

    async def _negotiate(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        greeting = encode_greeting(self.SUPPORTED_METHODS)
        writer.write(greeting)
        await writer.drain()

        method_resp = await _read_exactly(reader, 2)
        method = decode_method_response(method_resp)

        if method == 0xFF:
            raise MethodNegotiationFailed(
                "proxy rejected all offered methods", method_byte=0xFF
            )
        if method not in self.SUPPORTED_METHODS:
            raise MethodNegotiationFailed(
                f"proxy returned non-standard method 0x{method:02x}; "
                f"only {{0x00, 0x02}} are accepted",
                method_byte=method,
            )

        self._negotiated_method = method

        if method == METHOD_USER_PASS:
            if self.username is None or self.password is None:
                raise AuthFailed("proxy selected user/pass auth but no creds provided", 0xFF)
            auth = encode_auth_request(self.username, self.password)
            writer.write(auth)
            await writer.drain()
            auth_resp = await _read_exactly(reader, 2)
            status = decode_auth_response(auth_resp)
            if status != 0x00:
                raise AuthFailed(
                    f"user/pass auth failed, status=0x{status:02x}", status_byte=status
                )

    async def request_connect(
        self, host: str, port: int
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self._reader is None or self._writer is None:
            raise RuntimeError("connect() must be called before request_connect()")
        req = encode_connect_request(host, port)
        self._writer.write(req)
        await self._writer.drain()
        reply = await _read_exactly(self._reader, 4)
        atyp = reply[3]
        if atyp == 0x01:
            extra = 4 + 2
        elif atyp == 0x03:
            dlen = await _read_exactly(self._reader, 1)
            extra = dlen[0] + 2
        elif atyp == 0x04:
            extra = 16 + 2
        else:
            raise ReplyRejected(
                f"reply ATYP 0x{atyp:02x} not understood; raw reply={reply.hex()}",
                reply=reply,
            )
        tail = await _read_exactly(self._reader, extra)
        full_reply = reply + tail

        if not is_success_reply(full_reply):
            raise ReplyRejected(
                f"SOCKS5 connect reply not success: VER=0x{full_reply[0]:02x} "
                f"REP=0x{full_reply[1]:02x}",
                reply=full_reply,
            )
        return self._reader, self._writer

    async def aclose(self) -> None:
        if self._writer is None:
            return
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass
        self._reader = None
        self._writer = None

    async def __aenter__(self) -> "NioSocksClient":
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.aclose()


async def open_connection(
    proxy_host: str,
    proxy_port: int,
    host: str,
    port: int,
    *,
    username: Optional[str] = None,
    password: Optional[str] = None,
    tls: bool = False,
    tls_server_name: Optional[str] = None,
    tls_insecure: bool = False,
    tls_cafile: Optional[str] = None,
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """One-shot SOCKS5 connect: greeting+auth+request, return tunnel stream.

    Raises ReplyRejected if the proxy reply is anything other than VER=0x05, REP=0x00.
    """
    client = NioSocksClient(
        proxy_host,
        proxy_port,
        username=username,
        password=password,
        tls=tls,
        tls_server_name=tls_server_name,
        tls_insecure=tls_insecure,
        tls_cafile=tls_cafile,
    )
    await client.connect()
    try:
        return await client.request_connect(host, port)
    except BaseException:
        await client.aclose()
        raise