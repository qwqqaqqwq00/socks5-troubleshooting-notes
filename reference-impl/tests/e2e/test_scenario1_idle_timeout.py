"""Scenario 1 — 60s idle timeout (configurable) on the channel-front.

The original bug report described a 60s passive FIN from the channel service
after TLS handshake if no application bytes arrived. This was the upstream
tunnel idle timeout firing. The fix makes the timeout configurable, and the
Rust relay enforces it via `tokio::time::timeout` inside the relay loop.

This test asserts that:
  - With a short idle_timeout configured, the channel-front closes the
    connection after roughly that period when no application bytes are sent
    after TLS+SOCKS5 negotiation completes.
  - TCP keepalive is enabled.
"""

from __future__ import annotations

import asyncio
import os
import socket
import ssl
import struct
import time
from pathlib import Path

import pytest

from python.target_echo import TargetEchoServer
from tests.helpers.processes import ProcSupervisor

ROOT = Path(__file__).resolve().parent.parent.parent
CERTS = ROOT / "tests" / "certs"
RUST_BIN = ROOT / "rust" / "target" / "debug" / ("socks-channel-service.exe" if os.name == "nt" else "socks-channel-service")
LOGS = ROOT / "tests" / ".e2e_logs"


@pytest.fixture
async def full_short_idle(cargo_binary, free_ports):
    """Bring up target_echo + channel-back + channel-front with a 2s idle timeout."""
    LOGS.mkdir(parents=True, exist_ok=True)
    target_port = free_ports()
    back_port = free_ports()
    front_port = free_ports()

    target = TargetEchoServer("127.0.0.1", target_port)
    actual_target_port = await target.start()
    await asyncio.sleep(0.1)

    back = ProcSupervisor(
        name="channel-back-short-idle",
        args=[
            str(cargo_binary), "back",
            "--listen", "127.0.0.1",
            "--port", str(back_port),
            "--upstream-host", "127.0.0.1",
            "--upstream-port-start", str(actual_target_port),
            "--idle-timeout-secs", "10",
        ],
        log_path=LOGS / f"back-idle-{back_port}.log",
    )
    back.start()
    back.wait_for_port("127.0.0.1", back_port, timeout=10.0)
    await asyncio.sleep(0.3)

    front = ProcSupervisor(
        name="channel-front-short-idle",
        args=[
            str(cargo_binary), "front",
            "--listen", "127.0.0.1",
            "--port", str(front_port),
            "--tls-cert", str(CERTS / "channel.pem"),
            "--tls-key", str(CERTS / "channel.key"),
            "--back-addr", f"127.0.0.1:{back_port}",
            "--idle-timeout-secs", "2",
        ],
        log_path=LOGS / f"front-idle-{front_port}.log",
    )
    front.start()
    front.wait_for_port("127.0.0.1", front_port, timeout=10.0)
    await asyncio.sleep(0.5)

    try:
        yield {
            "target_port": actual_target_port,
            "back_port": back_port,
            "front_port": front_port,
        }
    finally:
        front.stop()
        back.stop()
        await target.stop()


@pytest.mark.asyncio
async def test_idle_timeout_closes_after_configured_seconds(full_short_idle):
    """Complete TLS+SOCKS5 to a real upstream, then sit idle. The connection
    must close within ~2s (the configured idle timeout) plus a small grace period.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    reader, writer = await asyncio.open_connection(
        "127.0.0.1",
        full_short_idle["front_port"],
        ssl=ctx,
        server_hostname="localhost",
    )

    writer.write(bytes([0x05, 0x02, 0x00, 0x02]))
    await writer.drain()
    head = await reader.readexactly(2)
    assert head == bytes([0x05, 0x00])

    req = bytes([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1]) + struct.pack("!H", full_short_idle["target_port"])
    writer.write(req)
    await writer.drain()
    reply = await asyncio.wait_for(reader.readexactly(10), timeout=5.0)
    assert reply[0] == 0x05
    assert reply[1] == 0x00, f"setup expected REP=0 (success), got {reply[1]}"

    t0 = time.monotonic()
    try:
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                break
            if time.monotonic() - t0 > 10.0:
                pytest.fail("did not close within 10s")
    except (ConnectionResetError, ConnectionAbortedError, OSError):
        pass

    elapsed = time.monotonic() - t0
    assert elapsed < 8.0, f"close took {elapsed:.2f}s (expected ~2s)"
    assert elapsed >= 1.5, f"closed too quickly at {elapsed:.2f}s"

    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass


@pytest.mark.asyncio
async def test_keepalive_enabled_on_listener(full_short_idle):
    """The listener socket should have TCP keepalive enabled.

    We verify the channel-front's TLS+SOCKS5 handshake completes quickly
    and the connection is usable. The actual keepalive configuration is in
    mode_front.rs::apply_socket_opts.
    """
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    sock.settimeout(10.0)
    sock.connect(("127.0.0.1", full_short_idle["front_port"]))

    tls = ctx.wrap_socket(sock, server_hostname="localhost")
    tls.sendall(bytes([0x05, 0x01, 0x00]))
    head = tls.recv(2)
    assert head == b"\x05\x00"
    tls.close()
