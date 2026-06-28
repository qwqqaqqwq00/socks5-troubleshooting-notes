"""connectivity_check() — the Scenario-2 fix at the detection layer.

These tests use a local in-process SOCKS5 server (with optional auth and
intentional failure modes) plus a local echo target. They verify that
connectivity_check only returns success when:

  (a) SOCKS5 handshake completed with a strict VER=0x05 REP=0x00 reply, AND
  (b) An application-layer echo round-trip round-tripped through the tunnel.

A buggy proxy that returns success on the SOCKS5 reply but then closes the
stream must be detected as failure (mimics the write/recv false-positive).
"""

from __future__ import annotations

import asyncio
import socket
import struct

import pytest

from python.niosocks_client.connectivity import connectivity_check
from python.niosocks_server.handler import (
    Socks5Config,
    Socks5Handler,
    UserPassCredential,
)
from python.target_echo import TargetEchoServer


@pytest.fixture
async def echo_target():
    server = TargetEchoServer("127.0.0.1", 0)
    port = await server.start()
    try:
        yield port
    finally:
        await server.stop()


async def _make_socks_server(config: Socks5Config):
    test_cfg = Socks5Config(
        user_pass=config.user_pass,
        idle_timeout=min(config.idle_timeout, 2.0),
        allow_no_auth=config.allow_no_auth,
    )

    async def on_client(r, w):
        try:
            await Socks5Handler(
                r, w,
                config=test_cfg,
                connector=lambda h, p: asyncio.open_connection(h, p),
            ).handle()
        except Exception:
            pass
        finally:
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(on_client, host="127.0.0.1", port=0)
    return server, server.sockets[0].getsockname()[1]


@pytest.mark.asyncio
async def test_happy_path(echo_target):
    server, port = await _make_socks_server(Socks5Config())
    try:
        sent, recv = await connectivity_check(
            "127.0.0.1", port, "127.0.0.1", echo_target, probe=b"ping-1\n"
        )
        assert b"ping-1\n" in sent
        assert b"ping-1\n" in recv
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_wrong_method_raises(echo_target):
    """Proxy that only accepts user/pass but the client offered no creds.
    The client offers (0x00, 0x02) and we configure the server to reject
    no-auth, so the server picks 0x02 and the client must complete auth.
    The client provides no creds, so the server returns AUTH_FAILURE
    and the client must raise. connectivity_check must raise ConnectivityFailed.
    """
    config = Socks5Config(
        user_pass=(UserPassCredential("alice", "secret"),),
        allow_no_auth=False,
    )
    server, port = await _make_socks_server(config)
    try:
        with pytest.raises(Exception):
            await connectivity_check(
                "127.0.0.1", port, "127.0.0.1", echo_target, probe=b"x"
            )
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_no_acceptable_method_raises(echo_target):
    """Proxy that rejects everything must produce ConnectivityFailed.
    """
    config = Socks5Config(allow_no_auth=False, user_pass=None)
    server, port = await _make_socks_server(config)
    try:
        with pytest.raises(Exception):
            await connectivity_check(
                "127.0.0.1", port, "127.0.0.1", echo_target, probe=b"x"
            )
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_echo_mismatch_raises(echo_target):
    """A buggy proxy that corrupts the echoed payload must be detected.
    """

    async def proxy_handler(reader, writer):
        try:
            sock = writer.get_extra_info("socket")
            if sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            await reader.readexactly(4)
            atyp = (await reader.readexactly(4 + 2))[3]
            tr, tw = await asyncio.open_connection("127.0.0.1", echo_target)
            writer.write(bytes([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
            # Relay but corrupt the echo response on the way back.
            try:
                while True:
                    chunk = await reader.read(8192)
                    if not chunk:
                        break
                    tw.write(chunk)
                    await tw.drain()
                    back = await tr.read(8192)
                    if not back:
                        break
                    corrupted = bytes([(b ^ 0xFF) for b in back])
                    writer.write(corrupted)
                    await writer.drain()
            except Exception:
                pass
            finally:
                for w in (writer, tw):
                    try:
                        w.close()
                        await w.wait_closed()
                    except Exception:
                        pass
        except Exception:
            try:
                writer.close()
            except Exception:
                pass

    server = await asyncio.start_server(proxy_handler, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        with pytest.raises(Exception):
            await connectivity_check("127.0.0.1", port, "127.0.0.1", echo_target, probe=b"abc")
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_proxy_closes_after_handshake(echo_target):
    """Mimics the Scenario-2 false-positive: SOCKS5 handshake completed
    but the proxy immediately closes the upstream. A naive write/recv probe
    would return 0 bytes (falsely treating it as "no data" rather than failure).
    connectivity_check must detect this and raise.
    """

    async def proxy_handler(reader, writer):
        try:
            sock = writer.get_extra_info("socket")
            if sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            await reader.readexactly(4)
            await reader.readexactly(4 + 2)
            # Send success but then immediately close.
            writer.write(bytes([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(proxy_handler, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        with pytest.raises(Exception):
            await connectivity_check("127.0.0.1", port, "127.0.0.1", echo_target, probe=b"x")
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_idle_timeout_in_check(echo_target):
    """connectivity_check with a very short idle_timeout must raise if the target is silent.
    """
    config = Socks5Config(idle_timeout=2.0)

    async def silent_proxy(reader, writer):
        try:
            sock = writer.get_extra_info("socket")
            if sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            await reader.readexactly(4)
            await reader.readexactly(4 + 2)
            writer.write(bytes([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
            # Then go silent forever.
            await asyncio.sleep(60)
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(silent_proxy, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        with pytest.raises(Exception):
            await connectivity_check(
                "127.0.0.1", port, "127.0.0.1", echo_target,
                probe=b"hi", idle_timeout=0.5,
            )
    finally:
        server.close()
        await server.wait_closed()