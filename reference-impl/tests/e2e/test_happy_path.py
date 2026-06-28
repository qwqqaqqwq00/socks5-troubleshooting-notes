"""End-to-end happy-path through the full chain:

  client --TLS--> channel-front --SOCKS5--> channel-back --TCP--> target_echo

Spins up all four components as separate processes and verifies that the
client can:
  (1) Complete the TLS handshake with the channel-front
  (2) Negotiate SOCKS5 method {0x00, 0x02} via the channel-front
  (3) Send a CONNECT request that the channel-front relays to the channel-back
  (4) The channel-back forwards to the target_echo
  (5) An echo round-trip returns the same bytes the client sent
"""

from __future__ import annotations

import asyncio
import os
import socket
import ssl
import struct
import time
from pathlib import Path
from typing import Tuple

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
CERTS = ROOT / "tests" / "certs"
RUST_BIN = ROOT / "rust" / "target" / "debug" / ("socks-channel-service.exe" if os.name == "nt" else "socks-channel-service")
LOGS = ROOT / "tests" / ".e2e_logs"

from python.niosocks_client.client import NioSocksClient
from python.niosocks_client.connectivity import connectivity_check
from python.niosocks_server.handler import Socks5Config
from python.niosocks_server.server import Socks5Server
from python.target_echo import TargetEchoServer

from tests.helpers.processes import ProcSupervisor, ensure_binary


@pytest.fixture(scope="module")
def cargo_binary() -> Path:
    return ensure_binary(RUST_BIN)


@pytest.fixture
async def full_chain(cargo_binary, free_ports):
    """Bring up target_echo + channel-back + channel-front as separate processes."""
    LOGS.mkdir(parents=True, exist_ok=True)
    target_port = free_ports()
    back_port = free_ports()
    front_port = free_ports()

    target = TargetEchoServer("127.0.0.1", target_port)
    target_port = await target.start()
    await asyncio.sleep(0.1)

    back = ProcSupervisor(
        name="channel-back",
        args=[
            str(cargo_binary), "back",
            "--listen", "127.0.0.1",
            "--port", str(back_port),
            "--upstream-host", "127.0.0.1",
            "--upstream-port-start", str(target_port),
            "--idle-timeout-secs", "30",
        ],
        log_path=LOGS / f"back-{back_port}.log",
    )
    back.start()
    back.wait_for_port("127.0.0.1", back_port, timeout=10.0)
    await asyncio.sleep(0.3)

    cert_path = CERTS / "channel.pem"
    key_path = CERTS / "channel.key"
    front = ProcSupervisor(
        name="channel-front",
        args=[
            str(cargo_binary), "front",
            "--listen", "127.0.0.1",
            "--port", str(front_port),
            "--tls-cert", str(cert_path),
            "--tls-key", str(key_path),
            "--back-addr", f"127.0.0.1:{back_port}",
            "--idle-timeout-secs", "30",
        ],
        log_path=LOGS / f"front-{front_port}.log",
    )
    front.start()
    front.wait_for_port("127.0.0.1", front_port, timeout=10.0)
    await asyncio.sleep(0.5)

    try:
        yield {
            "target_port": target_port,
            "back_port": back_port,
            "front_port": front_port,
            "cert_path": cert_path,
        }
    finally:
        front.stop()
        back.stop()
        await target.stop()


@pytest.mark.asyncio
async def test_happy_path_through_full_chain(full_chain):
    """End-to-end: TLS to channel-front, SOCKS5 through to target_echo."""
    sent, recv = await connectivity_check(
        "127.0.0.1",
        full_chain["front_port"],
        "127.0.0.1",
        full_chain["target_port"],
        probe=b"hello-payload\n",
        tls=True,
        tls_server_name="localhost",
        tls_insecure=True,
    )
    assert b"hello-payload\n" in sent
    assert b"hello-payload\n" in recv


@pytest.mark.asyncio
async def test_happy_path_via_raw_tls_socks(full_chain):
    """Same path, but using a raw TLS-stream + manual SOCKS5 framing to prove
    the channel-front is properly terminating TLS and speaking SOCKS5."""
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    reader, writer = await asyncio.open_connection(
        "127.0.0.1",
        full_chain["front_port"],
        ssl=ctx,
        server_hostname="localhost",
    )

    writer.write(bytes([0x05, 0x02, 0x00, 0x02]))
    await writer.drain()
    head = await reader.readexactly(2)
    assert head == bytes([0x05, 0x00]), f"expected method 0x00, got {head.hex()}"

    port = full_chain["target_port"]
    req = bytes([0x05, 0x01, 0x00, 0x01]) + socket.inet_aton("127.0.0.1") + struct.pack("!H", port)
    writer.write(req)
    await writer.drain()
    reply_head = await reader.readexactly(4)
    assert reply_head[0] == 0x05, f"reply VER 0x{reply_head[0]:02x}"
    assert reply_head[1] == 0x00, f"reply REP 0x{reply_head[1]:02x}"
    rest = await reader.readexactly(6)
    full_reply = reply_head + rest
    assert full_reply[0] == 0x05 and full_reply[1] == 0x00

    probe = b"raw-test-payload"
    framed = bytes([0xEC, 0x00]) + struct.pack("!H", len(probe)) + probe
    writer.write(framed)
    await writer.drain()
    got = await reader.readexactly(len(framed))
    assert got == framed, f"echo mismatch: sent {framed!r}, got {got!r}"

    writer.close()
    await writer.wait_closed()
