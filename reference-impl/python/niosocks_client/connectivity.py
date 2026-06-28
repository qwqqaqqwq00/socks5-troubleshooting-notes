from __future__ import annotations

import asyncio
import struct
from typing import Optional, Tuple

from .client import NioSocksClient
from .errors import ConnectivityFailed, ReplyRejected
from .framing import (
    decode_echo_probe,
    encode_echo_probe,
    is_success_reply,
)


ECHO_MAGIC_HEADER = bytes([0xEC, 0x00])


async def connectivity_check(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    probe: bytes = b"ping\n",
    *,
    idle_timeout: float = 5.0,
    username: Optional[str] = None,
    password: Optional[str] = None,
    tls: bool = False,
    tls_server_name: Optional[str] = None,
    tls_insecure: bool = False,
    tls_cafile: Optional[str] = None,
) -> Tuple[bytes, bytes]:
    """Validate end-to-end connectivity through a SOCKS5 tunnel.

    The Scenario-2 fix: a plain `write(b'hello') + recv(1024)` is not a valid
    connectivity probe because SOCKS5 failure leaves the socket ESTABLISHED and
    recv() can pick up stale reply bytes. This helper instead performs:

      1. A full SOCKS5 handshake with strict reply validation
         (reply[0]==0x05 AND reply[1]==0x00) — any other value raises.
      2. An application-layer echo round-trip: a framed probe
         (header [0xEC, 0x00, len_hi, len_lo] + payload) is written and the
         echo response is read with readexactly(4 + len) — never partial read.

    Returns (sent_probe_bytes, received_echo_bytes) on success.
    Raises ConnectivityFailed on any failure.
    """
    if not probe:
        raise ValueError("probe must be non-empty")

    client = NioSocksClient(
        proxy_host,
        proxy_port,
        username=username,
        password=password,
        idle_timeout=idle_timeout,
        tls=tls,
        tls_server_name=tls_server_name,
        tls_insecure=tls_insecure,
        tls_cafile=tls_cafile,
    )
    try:
        await client.connect()
    except Exception as e:
        raise ConnectivityFailed(f"socks5 handshake failed: {type(e).__name__}: {e!r}") from e

    try:
        try:
            reader, writer = await client.request_connect(target_host, target_port)
        except ReplyRejected as e:
            raise ConnectivityFailed(
                f"socks5 reply not success (raw={e.reply.hex()}); "
                f"is_success_reply={is_success_reply(e.reply)}"
            ) from e
        except Exception as e:
            raise ConnectivityFailed(f"socks5 connect request failed: {e}") from e

        framed = encode_echo_probe(probe)
        writer.write(framed)
        await writer.drain()

        try:
            header = await asyncio.wait_for(reader.readexactly(4), timeout=idle_timeout)
        except asyncio.IncompleteReadError as e:
            raise ConnectivityFailed(
                f"target closed stream before echo header (got {len(e.partial)} of 4 bytes)"
            ) from e
        except asyncio.TimeoutError as e:
            raise ConnectivityFailed(
                "timed out waiting for echo header from target"
            ) from e

        if header[:2] != ECHO_MAGIC_HEADER:
            raise ConnectivityFailed(
                f"echo header mismatch: got {header.hex()}, want {ECHO_MAGIC_HEADER.hex()}"
            )
        length = struct.unpack("!H", header[2:4])[0]
        if length == 0:
            raise ConnectivityFailed("echo header length is 0; target rejected probe")

        try:
            payload = await asyncio.wait_for(reader.readexactly(length), timeout=idle_timeout)
        except asyncio.IncompleteReadError as e:
            raise ConnectivityFailed(
                f"target closed stream mid-echo (got {len(e.partial)} of {length} bytes)"
            ) from e
        except asyncio.TimeoutError as e:
            raise ConnectivityFailed(
                f"timed out waiting for echo body ({length} bytes)"
            ) from e

        if payload != probe:
            raise ConnectivityFailed(
                f"echo mismatch: sent {probe!r}, got {payload!r}"
            )
        return framed, header + payload
    finally:
        await client.aclose()