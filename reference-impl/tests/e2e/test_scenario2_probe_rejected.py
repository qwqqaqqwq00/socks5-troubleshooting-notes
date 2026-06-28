"""Scenario 2 — `write(b'hello') + recv(1024)` is NOT a valid connectivity probe.

The original bug allowed `write('hello')` to succeed even when the SOCKS5
handshake failed (because the TCP socket remained ESTABLISHED) and `recv(1024)`
to return the leftover `[0x05, 0xFF]` failure bytes. The connectivity_check()
helper validates:

  1. Strict SOCKS5 reply (reply[0]==0x05 AND reply[1]==0x00).
  2. A full application-layer echo round-trip via the tunnel.
"""

from __future__ import annotations

import asyncio
import socket
import struct

import pytest

from python.niosocks_client.connectivity import connectivity_check
from python.niosocks_client.errors import ConnectivityFailed
from python.target_echo import TargetEchoServer


@pytest.fixture
async def echo_target():
    server = TargetEchoServer("127.0.0.1", 0)
    port = await server.start()
    try:
        yield port
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_naive_probe_succeeds_on_handshake_failure(echo_target):
    """Reproduce the original bug: a naive probe (`write(b'hello') + recv(1024)`)
    reports "connectivity OK" even when the SOCKS5 handshake failed.

    With the strict SOCKS5 reply validation + echo round-trip, the same setup
    MUST raise ConnectivityFailed.
    """
    async def broken_proxy(reader, writer):
        try:
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            await reader.readexactly(4)
            await reader.readexactly(6)
            writer.write(bytes([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
            await asyncio.sleep(2.0)
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(broken_proxy, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(bytes([0x05, 0x01, 0x00]))
        await writer.drain()
        head = await asyncio.wait_for(reader.readexactly(2), timeout=2.0)
        assert head == b"\x05\x00"

        req = bytes([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1]) + struct.pack("!H", echo_target)
        writer.write(req)
        await writer.drain()
        reply = await asyncio.wait_for(reader.readexactly(10), timeout=2.0)
        assert reply[0] == 0x05
        assert reply[1] == 0x05, f"setup expected REP=5 (refused), got {reply[1]}"

        writer.write(b"hello")
        await writer.drain()
        try:
            leftover = await asyncio.wait_for(reader.readexactly(1024), timeout=0.5)
            print(f"naive probe leftover (would be FALSELY treated as 'connected'): {leftover!r}")
        except asyncio.IncompleteReadError as e:
            leftover = e.partial
            print(f"naive probe leftover (would be FALSELY treated as 'connected'): {leftover!r}")
        except asyncio.TimeoutError:
            pass

        writer.close()
        await writer.wait_closed()

        with pytest.raises(ConnectivityFailed):
            await connectivity_check(
                "127.0.0.1", port, "127.0.0.1", echo_target,
                probe=b"hello", idle_timeout=2.0,
            )
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_connectivity_check_raises_when_proxy_returns_error(echo_target):
    async def broken_proxy(reader, writer):
        try:
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            await reader.readexactly(4)
            await reader.readexactly(6)
            writer.write(bytes([0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(broken_proxy, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        with pytest.raises(ConnectivityFailed):
            await connectivity_check(
                "127.0.0.1", port, "127.0.0.1", echo_target,
                probe=b"x", idle_timeout=1.0,
            )
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_connectivity_check_requires_echo_roundtrip():
    """A proxy that returns success on the SOCKS5 reply but then drops all
    application bytes (so the echo round-trip never happens) must be detected
    as failed. This is the structural Scenario-2 fix: a SOCKS5 success reply
    alone is NOT sufficient evidence of connectivity.
    """
    async def blackhole_proxy(reader, writer):
        try:
            head = await reader.readexactly(2)
            nmethods = head[1]
            await reader.readexactly(nmethods)
            writer.write(bytes([0x05, 0x00]))
            await writer.drain()
            await reader.readexactly(4)
            await reader.readexactly(6)
            writer.write(bytes([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]))
            await writer.drain()
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(blackhole_proxy, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        with pytest.raises(ConnectivityFailed):
            await connectivity_check(
                "127.0.0.1", port, "127.0.0.1", 9999,
                probe=b"x", idle_timeout=0.5,
            )
    finally:
        server.close()
        await server.wait_closed()
