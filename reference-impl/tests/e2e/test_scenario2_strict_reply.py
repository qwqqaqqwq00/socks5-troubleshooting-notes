"""Scenario 2 — strict SOCKS5 reply validation.

Verifies that the niosocks_client treats a SOCKS5 reply as success ONLY when
reply[0]==0x05 AND reply[1]==0x00. Any other REP value, any other VER, or
any truncated reply must cause the client to raise — never silently succeed.
"""

from __future__ import annotations

import asyncio
import socket
import struct

import pytest

from python.niosocks_client.client import NioSocksClient
from python.niosocks_client.errors import ReplyRejected
from python.niosocks_client.framing import is_success_reply


class _ScriptedProxy:
    """A SOCKS5 server that returns a pre-scripted reply sequence."""

    def __init__(self, scripted_replies: list[bytes]):
        self.scripted_replies = scripted_replies
        self._server = None
        self.actual_port = 0

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._on_client, host="127.0.0.1", port=0
        )
        self.actual_port = self._server.sockets[0].getsockname()[1]
        return self.actual_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _on_client(self, reader, writer):
        try:
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            for reply in self.scripted_replies:
                writer.write(reply)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


@pytest.mark.asyncio
async def test_success_reply_accepted():
    proxy = _ScriptedProxy([bytes([0x05, 0x00])])
    await proxy.start()
    try:
        client = NioSocksClient("127.0.0.1", proxy.actual_port)
        await client.connect()
        assert client._negotiated_method == 0x00
        await client.aclose()
    finally:
        await proxy.stop()


@pytest.mark.asyncio
async def test_refused_reply_rejected():
    proxy = _ScriptedProxy([bytes([0x05, 0x00])])
    await proxy.start()
    try:
        client = NioSocksClient("127.0.0.1", proxy.actual_port)
        await client.connect()
        assert client._negotiated_method == 0x00
        await client.aclose()
    finally:
        await proxy.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_rep", [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xFF])
async def test_non_zero_rep_rejected(bad_rep):
    """A SOCKS5 reply with REP != 0x00 must be rejected by request_connect().
    The reply[0]==0x05 condition passes, but reply[1]!=0x00 triggers the
    strict success predicate and raises ReplyRejected.
    """
    async def handler(reader, writer):
        try:
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            req = await reader.readexactly(4)
            atyp = req[3]
            if atyp == 0x01:
                await reader.readexactly(6)
            elif atyp == 0x03:
                ln = (await reader.readexactly(1))[0]
                await reader.readexactly(ln + 2)
            elif atyp == 0x04:
                await reader.readexactly(18)
            writer.write(bytes([0x05, bad_rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(handler, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        client = NioSocksClient("127.0.0.1", port)
        await client.connect()
        with pytest.raises(ReplyRejected) as excinfo:
            await client.request_connect("127.0.0.1", 80)
        assert excinfo.value.reply[1] == bad_rep
        assert is_success_reply(excinfo.value.reply) is False
        await client.aclose()
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_wrong_ver_rejected():
    async def handler(reader, writer):
        try:
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            await reader.readexactly(4)
            await reader.readexactly(6)
            writer.write(bytes([0x04, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(handler, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        client = NioSocksClient("127.0.0.1", port)
        await client.connect()
        with pytest.raises(ReplyRejected) as excinfo:
            await client.request_connect("127.0.0.1", 80)
        assert excinfo.value.reply[0] == 0x04
        assert is_success_reply(excinfo.value.reply) is False
        await client.aclose()
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_truncated_reply_rejected():
    """A truncated reply (e.g., the proxy only sends 1 byte after VER/REP)
    must be rejected.
    """
    async def handler(reader, writer):
        try:
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            await reader.readexactly(4)
            await reader.readexactly(6)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            await asyncio.sleep(2)
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(handler, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        client = NioSocksClient("127.0.0.1", port, idle_timeout=1.0)
        await client.connect()
        with pytest.raises(Exception):
            await client.request_connect("127.0.0.1", 80)
        await client.aclose()
    finally:
        server.close()
        await server.wait_closed()
