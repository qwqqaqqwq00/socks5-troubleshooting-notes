"""Scenario 1 — partial-writes test for the channel-front's SOCKS5 reader.

Reproduces the failure mode described in docs/niosocks-issues.md: the channel-
front's SOCKS5 reader was synchronous (`read(2)`, `read(N)`), and under netem
20ms the greeting could split into multiple segments. With `read_exact` loops
this is impossible; this test asserts that even with an artificially slow
greeting (byte-by-byte over the wire), the channel-front still parses the
handshake correctly.
"""

from __future__ import annotations

import asyncio
import os
import socket
import ssl
from pathlib import Path

import pytest

from tests.helpers.processes import ProcSupervisor

ROOT = Path(__file__).resolve().parent.parent.parent
CERTS = ROOT / "tests" / "certs"
RUST_BIN = ROOT / "rust" / "target" / "debug" / ("socks-channel-service.exe" if os.name == "nt" else "socks-channel-service")
LOGS = ROOT / "tests" / ".e2e_logs"


@pytest.fixture
async def front_only(cargo_binary, free_ports):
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
        log_path=LOGS / f"front-partial-{port}.log",
    )
    front.start()
    front.wait_for_port("127.0.0.1", port, timeout=10.0)
    await asyncio.sleep(0.3)
    try:
        yield port
    finally:
        front.stop()


@pytest.mark.asyncio
async def test_byte_by_byte_greeting(front_only):
    """Send the 4-byte greeting one byte at a time with a small delay. The
    channel-front must still parse it correctly because it uses read_exact
    loops, not fixed read(N)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    reader, writer = await asyncio.open_connection(
        "127.0.0.1", front_only, ssl=ctx, server_hostname="localhost"
    )

    for byte in (0x05, 0x02, 0x00, 0x02):
        writer.write(bytes([byte]))
        await writer.drain()
        await asyncio.sleep(0.01)

    method_resp = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
    assert method_resp[0] == 0x05, f"VER 0x{method_resp[0]:02x}"
    assert method_resp[1] in (0x00, 0x02, 0xFF), (
        f"non-standard method 0x{method_resp[1]:02x}"
    )

    writer.close()
    await writer.wait_closed()


@pytest.mark.asyncio
async def test_split_connect_request(front_only):
    """Send the CONNECT request in two pieces: the 4-byte head first, then
    the 6-byte body (IPv4 + port). The channel-front's reader must
    concatenate them correctly.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    reader, writer = await asyncio.open_connection(
        "127.0.0.1", front_only, ssl=ctx, server_hostname="localhost"
    )

    writer.write(bytes([0x05, 0x02, 0x00, 0x02]))
    await writer.drain()
    method_resp = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
    assert method_resp[0] == 0x05
    assert method_resp[1] in (0x00, 0x02, 0xFF)

    head = bytes([0x05, 0x01, 0x00, 0x01])
    writer.write(head)
    await writer.drain()
    await asyncio.sleep(0.02)
    body = bytes([127, 0, 0, 1, 0x27, 0x0F])
    writer.write(body)
    await writer.drain()

    reply = await asyncio.wait_for(reader.readexactly(10), timeout=5.0)
    assert reply[0] == 0x05, f"reply VER 0x{reply[0]:02x}"

    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass
