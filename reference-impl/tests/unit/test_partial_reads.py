"""Partial-read tests using an in-process asyncio server.

These tests reproduce the partial-read failure mode of Scenario 1 (channel
service state machine reading `read(2)` then `read(N)` instead of looping
readexactly). They use a hand-rolled proxy that intentionally fragments its
greeting response into 1-byte sends; the client must still negotiate
correctly because it uses readexactly on the reader.
"""

from __future__ import annotations

import asyncio
import socket
import struct

import pytest

from python.niosocks_client.client import NioSocksClient
from python.niosocks_client.errors import (
    MethodNegotiationFailed,
    ReplyRejected,
)
from python.niosocks_client.framing import (
    decode_connect_reply,
    encode_connect_request,
    encode_greeting,
    is_success_reply,
)
from python.niosocks_server.handler import Socks5Config, Socks5Handler


async def _set_tcp_nodelay(sock: socket.socket) -> None:
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


async def _upstream_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(8192)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def _default_connector(host: str, port: int):
    return await asyncio.open_connection(host, port)


class FragmentingProxy:
    """SOCKS5 proxy that intentionally fragments its greeting response into 1-byte sends."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port
        self._server = None
        self.actual_port = 0

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._on_client, host=self.host, port=self.port
        )
        self.actual_port = self._server.sockets[0].getsockname()[1]
        return self.actual_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _on_client(self, reader, writer):
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

        try:
            head = await reader.readexactly(2)
            ver, nmethods = head[0], head[1]
            if ver != 0x05:
                writer.close()
                return
            offered = await reader.readexactly(nmethods)

            chosen = 0xFF
            for m in offered:
                if m in (0x00, 0x02):
                    chosen = m
                    break

            # Fragment the method-selection response into 1-byte writes.
            await asyncio.sleep(0.001)
            writer.write(bytes([0x05]))
            await writer.drain()
            await asyncio.sleep(0.001)
            writer.write(bytes([chosen]))
            await writer.drain()

            if chosen == 0xFF:
                writer.close()
                return

            if chosen == 0x02:
                auth_head = await reader.readexactly(2)
                ulen = auth_head[1]
                ubytes = await reader.readexactly(ulen)
                plen_b = await reader.readexactly(1)
                plen = plen_b[0]
                await reader.readexactly(plen)
                writer.write(bytes([0x01, 0x00]))
                await writer.drain()

            req_head = await reader.readexactly(4)
            ver2, cmd, rsv, atyp = req_head
            if atyp == 0x01:
                addr_bytes = await reader.readexactly(4)
                host = ".".join(str(b) for b in addr_bytes)
            elif atyp == 0x03:
                l = (await reader.readexactly(1))[0]
                addr_bytes = await reader.readexactly(l)
                host = addr_bytes.decode("utf-8", errors="replace")
            else:
                writer.close()
                return
            port_b = await reader.readexactly(2)
            port = struct.unpack("!H", port_b)[0]

            if cmd != 0x01:
                writer.close()
                return

            try:
                tr, tw = await asyncio.open_connection(host, port)
            except OSError:
                writer.write(bytes([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
                await writer.drain()
                writer.close()
                return

            writer.write(bytes([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()

            try:
                await asyncio.gather(
                    _upstream_echo(reader, tw),
                    _upstream_echo(tr, writer),
                    return_exceptions=True,
                )
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
                try:
                    tw.close()
                    await tw.wait_closed()
                except Exception:
                    pass
        except Exception:
            try:
                writer.close()
            except Exception:
                pass


@pytest.fixture
async def fragmenting_proxy():
    p = FragmentingProxy()
    port = await p.start()
    yield port
    await p.stop()


@pytest.fixture
async def echo_target():
    """Plain TCP echo server for the proxy to forward to."""
    async def on_client(reader, writer):
        try:
            while True:
                data = await reader.read(8192)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(on_client, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_client_handles_fragmented_greeting(fragmenting_proxy, echo_target):
    """The proxy fragments the method-selection response into 2 separate TCP segments.
    A naive `read(2)` could return just `[0x05]` and a naive implementation
    would treat that as a malformed reply. The client uses readexactly and
    must succeed.
    """
    client = NioSocksClient("127.0.0.1", fragmenting_proxy)
    await client.connect()
    reader, writer = await client.request_connect("127.0.0.1", echo_target)

    writer.write(b"hello")
    await writer.drain()
    got = await reader.readexactly(5)
    assert got == b"hello"
    await client.aclose()


@pytest.mark.asyncio
async def test_method_byte_never_zero_x23(fragmenting_proxy):
    """The fragmenting proxy must never reply with the non-standard 0x23 byte,
    because the standard {0x00, 0x02} are the only ones it offers and chooses.
    This is the structural test for the original 'auth ver5.23' failure mode.
    """
    client = NioSocksClient("127.0.0.1", fragmenting_proxy)
    await client.connect()
    method = client._negotiated_method
    assert method in (0x00, 0x02), f"non-standard method 0x{method:02x}"
    await client.aclose()


@pytest.mark.asyncio
async def test_reject_nonstandard_method_byte():
    """A buggy proxy that returns 0x23 must be rejected by the client.
    """
    async def on_client(reader, writer):
        try:
            await reader.readexactly(2)
            nmethods = (await reader.readexactly(1))[0]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x23]))
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(on_client, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        client = NioSocksClient("127.0.0.1", port)
        with pytest.raises(MethodNegotiationFailed) as excinfo:
            await client.connect()
        assert excinfo.value.method_byte == 0x23
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_strict_reply_rejects_non_zero_rep():
    """A reply with REP != 0x00 must be rejected by the client.
    Mirrors Scenario 2 (strict SOCKS5 reply validation).
    """
    async def on_client(reader, writer):
        try:
            await reader.readexactly(2)
            nmethods = (await reader.readexactly(1))[0]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            await reader.readexactly(4)
            # ATYP=1 + 4 bytes addr + 2 bytes port
            await reader.readexactly(6)
            writer.write(bytes([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(on_client, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        client = NioSocksClient("127.0.0.1", port)
        await client.connect()
        with pytest.raises(ReplyRejected) as excinfo:
            await client.request_connect("127.0.0.1", 9)
        assert excinfo.value.reply[1] == 0x05
        assert is_success_reply(excinfo.value.reply) is False
    finally:
        server.close()
        await server.wait_closed()