"""Helpers for low-level socket operations used in the structural tests."""

from __future__ import annotations

import socket
import struct
from typing import Tuple


def make_tcp_nodelay_sock() -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    return s


def connect(host: str, port: int) -> socket.socket:
    s = make_tcp_nodelay_sock()
    s.connect((host, port))
    return s


def recv_exact(sock: socket.socket, n: int, timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise EOFError(f"peer closed: got {n - remaining} of {n}")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def assert_no_nonstandard_method_byte(reply_method_byte: int) -> None:
    if reply_method_byte not in (0x00, 0x02, 0xFF):
        raise AssertionError(
            f"non-standard method byte 0x{reply_method_byte:02x}; "
            f"only {{0x00, 0x02, 0xFF}} allowed"
        )


def parse_socks_reply(raw: bytes) -> Tuple[int, int, int, int, bytes]:
    """Returns (ver, rep, rsv, atyp, rest). `rest` excludes the header."""
    if len(raw) < 4:
        raise ValueError(f"reply too short: {len(raw)}")
    ver, rep, rsv, atyp = raw[0], raw[1], raw[2], raw[3]
    return ver, rep, rsv, atyp, raw[4:]