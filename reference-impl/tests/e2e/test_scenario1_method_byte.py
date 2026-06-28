"""Scenario 1 acceptance tests for the channel-front's method-byte handling.

Verifies that the channel-front never emits a non-standard method byte such
as `0x23` as the response to a SOCKS5 greeting, regardless of which subset of
{0x00, 0x02} the client offers. This is the structural fix for the
"auth ver5.23" error described in docs/niosocks-issues.md.
"""

from __future__ import annotations

import asyncio
import os
import socket
import ssl
import struct
from pathlib import Path

import pytest

from tests.helpers.processes import ProcSupervisor
from tests.helpers.sockets import assert_no_nonstandard_method_byte

ROOT = Path(__file__).resolve().parent.parent.parent
CERTS = ROOT / "tests" / "certs"
RUST_BIN = ROOT / "rust" / "target" / "debug" / ("socks-channel-service.exe" if os.name == "nt" else "socks-channel-service")
LOGS = ROOT / "tests" / ".e2e_logs"


@pytest.fixture
async def front_only(cargo_binary, free_ports):
    """Bring up just the channel-front; the client talks to it directly."""
    LOGS.mkdir(parents=True, exist_ok=True)
    port = free_ports()

    front = ProcSupervisor(
        name="channel-front",
        args=[
            str(cargo_binary), "front",
            "--listen", "127.0.0.1",
            "--port", str(port),
            "--tls-cert", str(CERTS / "channel.pem"),
            "--tls-key", str(CERTS / "channel.key"),
            "--back-addr", f"127.0.0.1:{free_ports()}",
            "--idle-timeout-secs", "30",
        ],
        log_path=LOGS / f"front-method-byte-{port}.log",
    )
    front.start()
    front.wait_for_port("127.0.0.1", port, timeout=10.0)
    await asyncio.sleep(0.3)
    try:
        yield port
    finally:
        front.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("offered", [
    [0x00],
    [0x00, 0x02],
    [0x02, 0x00],
])
async def test_method_reply_never_contains_0x23(front_only, offered):
    """For every subset of {0x00, 0x02} the client might offer (where at least
    0x00 is included, which the channel-front accepts), the channel-front
    must reply with one of {0x00, 0x02, 0xFF} — NEVER 0x23 or any other byte.

    Note: [0x02] alone is excluded because the channel-front does not
    implement user/pass auth in this reference, so it correctly replies
    0xFF and closes the connection.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    reader, writer = await asyncio.open_connection(
        "127.0.0.1", front_only, ssl=ctx, server_hostname="localhost"
    )

    nmethods = len(offered)
    greeting = bytes([0x05, nmethods, *offered])
    writer.write(greeting)
    await writer.drain()

    method_resp = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
    assert method_resp[0] == 0x05, f"VER byte 0x{method_resp[0]:02x}"
    assert_no_nonstandard_method_byte(method_resp[1])

    writer.close()
    await writer.wait_closed()


@pytest.mark.asyncio
async def test_method_byte_0x23_structural_test(front_only):
    """Structural test: even when the client offers ONLY {0x00, 0x02}, the
    method reply must come back as 0x00 or 0x02 (or 0xFF if no method matches).
    This is the regression test for the original 'auth ver5.23' failure.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", front_only, ssl=ctx, server_hostname="localhost"
    )
    writer.write(bytes([0x05, 0x02, 0x00, 0x02]))
    await writer.drain()
    method_resp = await reader.readexactly(2)
    assert method_resp[0] == 0x05
    assert method_resp[1] in (0x00, 0x02), (
        f"non-standard method byte 0x{method_resp[1]:02x}; "
        f"only {{0x00, 0x02, 0xFF}} allowed"
    )
    writer.close()
    await writer.wait_closed()


@pytest.mark.asyncio
async def test_method_byte_0x23_in_raw_tcp_byte_stream(front_only):
    """Inspect the raw TCP byte stream from the channel-front and verify that
    none of the bytes it sends as part of the SOCKS5 greeting reply is 0x23.
    """
    raw = socket.create_connection(("127.0.0.1", front_only))
    raw.settimeout(3.0)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    tls = ctx.wrap_socket(raw, server_hostname="localhost")
    tls.sendall(bytes([0x05, 0x02, 0x00, 0x02]))
    head = tls.recv(2)
    assert head[0] == 0x05
    assert head[1] != 0x23, f"got non-standard 0x23: {head.hex()}"
    assert head[1] in (0x00, 0x02, 0xFF), f"got unexpected byte 0x{head[1]:02x}"
    tls.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("offered", [
    [0x02],
    [0x01],
    [0xFF],
    [0x23],
    [0x23, 0x05],
    [0x91, 0xAA, 0xBB],
])
async def test_no_acceptable_method_returns_0xFF(front_only, offered):
    """Regression test for the protocol-conformance bug in the Rust server:
    when the client offers only non-standard methods (e.g. 0x02, 0x23, etc.)
    the server MUST write [0x05, 0xFF] before closing, per RFC 1928 §3.
    Previously the server returned before writing and the client saw EOF.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    reader, writer = await asyncio.open_connection(
        "127.0.0.1", front_only, ssl=ctx, server_hostname="localhost"
    )

    nmethods = len(offered)
    greeting = bytes([0x05, nmethods, *offered])
    writer.write(greeting)
    await writer.drain()

    method_resp = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
    assert method_resp == bytes([0x05, 0xFF]), (
        f"expected [0x05, 0xFF] no-acceptable reply for offered={[hex(m) for m in offered]}; "
        f"got {method_resp.hex()}"
    )
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass
