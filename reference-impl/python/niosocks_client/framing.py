from __future__ import annotations

import struct
from typing import Tuple

METHOD_NO_AUTH = 0x00
METHOD_USER_PASS = 0x02

AUTH_VERSION = 0x01
AUTH_SUCCESS = 0x00
AUTH_FAILURE = 0x01

ADDR_IPV4 = 0x01
ADDR_DOMAIN = 0x03
ADDR_IPV6 = 0x04

CMD_CONNECT = 0x01

RSV = 0x00


def encode_greeting(methods: Tuple[int, ...]) -> bytes:
    methods_clean = tuple(m for m in methods if m in (METHOD_NO_AUTH, METHOD_USER_PASS))
    if not methods_clean:
        raise ValueError("methods must contain at least one of {0x00, 0x02}")
    nmethods = len(methods_clean)
    return bytes([0x05, nmethods, *methods_clean])


def decode_method_response(data: bytes) -> int:
    if len(data) != 2:
        raise ValueError(f"method response must be exactly 2 bytes, got {len(data)}")
    if data[0] != 0x05:
        raise ValueError(f"VER must be 0x05, got 0x{data[0]:02x}")
    return data[1]


def encode_auth_request(username: str, password: str) -> bytes:
    u = username.encode("utf-8")
    p = password.encode("utf-8")
    if len(u) > 255 or len(p) > 255:
        raise ValueError("username/password must be <= 255 bytes utf-8")
    return bytes([AUTH_VERSION, len(u), *u, len(p), *p])


def decode_auth_response(data: bytes) -> int:
    if len(data) != 2:
        raise ValueError(f"auth response must be exactly 2 bytes, got {len(data)}")
    if data[0] != AUTH_VERSION:
        raise ValueError(f"auth VER must be 0x01, got 0x{data[0]:02x}")
    return data[1]


def encode_connect_request(host: str, port: int, port_is_network_byte_order: bool = True) -> bytes:
    try:
        import ipaddress

        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv4Address):
            addr_type = ADDR_IPV4
            addr_bytes = ip.packed
        else:
            addr_type = ADDR_IPV6
            addr_bytes = ip.packed
    except ValueError:
        addr_type = ADDR_DOMAIN
        b = host.encode("utf-8")
        if len(b) > 255:
            raise ValueError("domain too long for SOCKS5 ATYP=0x03")
        addr_bytes = bytes([len(b), *b])

    if not (0 <= port <= 0xFFFF):
        raise ValueError(f"port {port} out of range")
    port_bytes = struct.pack("!H", port) if port_is_network_byte_order else struct.pack(">H", port)
    return bytes([0x05, CMD_CONNECT, RSV, addr_type, *addr_bytes, *port_bytes])


def decode_connect_reply(data: bytes) -> Tuple[int, int, str, int]:
    if len(data) < 4:
        raise ValueError(f"reply too short: {len(data)} bytes")
    ver, rep, rsv, atyp = data[0], data[1], data[2], data[3]
    if ver != 0x05:
        raise ValueError(f"reply VER must be 0x05, got 0x{ver:02x}")
    if rsv != RSV:
        raise ValueError(f"reply RSV must be 0x00, got 0x{rsv:02x}")
    offset = 4
    if atyp == ADDR_IPV4:
        if len(data) < offset + 4 + 2:
            raise ValueError("reply truncated for ATYP=0x01")
        bnd_addr = ".".join(str(b) for b in data[offset:offset + 4])
        offset += 4
    elif atyp == ADDR_DOMAIN:
        if len(data) < offset + 1:
            raise ValueError("reply truncated for ATYP=0x03 domain len")
        dlen = data[offset]
        offset += 1
        if len(data) < offset + dlen + 2:
            raise ValueError("reply truncated for ATYP=0x03 domain bytes")
        bnd_addr = data[offset:offset + dlen].decode("utf-8", errors="replace")
        offset += dlen
    elif atyp == ADDR_IPV6:
        if len(data) < offset + 16 + 2:
            raise ValueError("reply truncated for ATYP=0x04")
        bnd_addr = data[offset:offset + 16].hex()
        offset += 16
    else:
        raise ValueError(f"reply ATYP 0x{atyp:02x} unsupported")
    bnd_port = struct.unpack("!H", data[offset:offset + 2])[0]
    return rep, atyp, bnd_addr, bnd_port


def is_success_reply(reply: bytes) -> bool:
    """Strict success predicate: reply[0]==0x05 AND reply[1]==0x00.

    Anything else — including non-zero REP, truncated reply, or stray bytes —
    is treated as failure. This is the Scenario-2 fix at the protocol layer.
    """
    if len(reply) < 2:
        return False
    return reply[0] == 0x05 and reply[1] == 0x00


def encode_echo_probe(payload: bytes) -> bytes:
    if not payload:
        raise ValueError("probe payload must be non-empty")
    if len(payload) > 0xFFFF:
        raise ValueError("probe payload too large")
    return bytes([0xEC, 0x00]) + struct.pack("!H", len(payload)) + payload


def decode_echo_probe(data: bytes) -> Tuple[int, int, bytes]:
    if len(data) < 4 or data[0] != 0xEC or data[1] != 0x00:
        raise ValueError(f"not an echo probe header, got {data[:4].hex()}")
    length = struct.unpack("!H", data[2:4])[0]
    if len(data) < 4 + length:
        raise ValueError(f"echo probe truncated: have {len(data) - 4} of {length}")
    return 0xEC, length, data[4:4 + length]