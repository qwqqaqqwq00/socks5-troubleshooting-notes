from __future__ import annotations

import asyncio
import logging
import socket
import struct
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional, Tuple

log = logging.getLogger("niosocks_server")

METHOD_NO_AUTH = 0x00
METHOD_USER_PASS = 0x02
METHOD_NO_ACCEPTABLE = 0xFF

AUTH_VERSION = 0x01
AUTH_SUCCESS = 0x00
AUTH_FAILURE = 0x01

ADDR_IPV4 = 0x01
ADDR_DOMAIN = 0x03
ADDR_IPV6 = 0x04

CMD_CONNECT = 0x01
CMD_BIND = 0x02
CMD_UDP_ASSOCIATE = 0x03

RSV = 0x00

REP_SUCCESS = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_NET_UNREACHABLE = 0x03
REP_HOST_UNREACHABLE = 0x04
REP_REFUSED = 0x05
REP_TTL_EXPIRED = 0x06
REP_CMD_UNSUPPORTED = 0x07
REP_ATYP_UNSUPPORTED = 0x08


@dataclass
class UserPassCredential:
    username: str
    password: str


@dataclass
class BindResult:
    host: str
    port: int


@dataclass
class Socks5Config:
    user_pass: Optional[Tuple[UserPassCredential, ...]] = None
    idle_timeout: float = 60.0
    allow_no_auth: bool = True


Connector = Callable[[str, int], Awaitable[Tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


async def _read_exactly(reader: asyncio.StreamReader, n: int) -> bytes:
    return await reader.readexactly(n)


async def _set_tcp_nodelay(sock: socket.socket) -> None:
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


async def _set_keepalive(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)


class Socks5Handler:
    """Per-connection SOCKS5 handler.

    Critical properties (Scenario-1 fix):
      - All reads use readexactly().
      - Method bytes advertised to clients are restricted to the standard set
        {0x00, 0x02}. The server never sends the non-standard 0x23 byte that
        caused the original `auth ver5.23` error.
      - Idle timeout is configurable; TCP keepalive is enabled on the client
        socket.
    """

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        config: Socks5Config,
        connector: Connector,
    ):
        self.reader = reader
        self.writer = writer
        self.config = config
        self.connector = connector
        self.peer = writer.get_extra_info("peername")
        self._method: int = METHOD_NO_AUTH

    async def handle(self) -> None:
        sock = self.writer.get_extra_info("socket")
        if sock is not None:
            await _set_tcp_nodelay(sock)
            await _set_keepalive(sock)

        try:
            async def _run() -> None:
                await self._handle_greeting()
                if self.config.user_pass is not None and self._method == METHOD_USER_PASS:
                    await self._handle_user_pass()
                await self._handle_request()

            await asyncio.wait_for(_run(), timeout=self.config.idle_timeout)
        except asyncio.IncompleteReadError:
            log.info("[%s] client closed stream mid-handshake", self.peer)
        except asyncio.TimeoutError:
            log.info("[%s] handler idle timeout %.1fs", self.peer, self.config.idle_timeout)
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass
        except Exception:
            log.exception("[%s] handler error", self.peer)
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass

    async def _handle_greeting(self) -> None:
        head = await _read_exactly(self.reader, 2)
        ver, nmethods = head[0], head[1]
        if ver != 0x05:
            log.warning("[%s] non-SOCKS5 greeting VER=0x%02x", self.peer, ver)
            self.writer.write(bytes([0x05, METHOD_NO_ACCEPTABLE]))
            await self.writer.drain()
            raise ConnectionError("non-SOCKS5 greeting")

        offered = await _read_exactly(self.reader, nmethods)
        allowed: list[int] = []
        if self.config.allow_no_auth:
            allowed.append(METHOD_NO_AUTH)
        if self.config.user_pass is not None:
            allowed.append(METHOD_USER_PASS)
        chosen = METHOD_NO_ACCEPTABLE
        for m in offered:
            if m in (METHOD_NO_AUTH, METHOD_USER_PASS) and m in allowed:
                chosen = m
                break

        self.writer.write(bytes([0x05, chosen]))
        await self.writer.drain()

        if chosen == METHOD_NO_ACCEPTABLE:
            log.info("[%s] no acceptable method (offered=%s)", self.peer, offered.hex())
            raise ConnectionError("no acceptable method")

        self._method = chosen

    async def _handle_user_pass(self) -> None:
        head = await _read_exactly(self.reader, 2)
        ver, ulen = head[0], head[1]
        if ver != AUTH_VERSION:
            self.writer.write(bytes([AUTH_VERSION, AUTH_FAILURE]))
            await self.writer.drain()
            raise ConnectionError("bad auth version")
        ubytes = await _read_exactly(self.reader, ulen)
        plen_b = await _read_exactly(self.reader, 1)
        plen = plen_b[0]
        pbytes = await _read_exactly(self.reader, plen)

        username = ubytes.decode("utf-8", errors="replace")
        password = pbytes.decode("utf-8", errors="replace")
        ok = False
        if self.config.user_pass is not None:
            for cred in self.config.user_pass:
                if cred.username == username and cred.password == password:
                    ok = True
                    break

        if not ok:
            log.info("[%s] auth failed for user=%r", self.peer, username)
            self.writer.write(bytes([AUTH_VERSION, AUTH_FAILURE]))
            await self.writer.drain()
            raise ConnectionError("bad credentials")
        self.writer.write(bytes([AUTH_VERSION, AUTH_SUCCESS]))
        await self.writer.drain()

    async def _handle_request(self) -> None:
        head = await _read_exactly(self.reader, 4)
        ver, cmd, rsv, atyp = head[0], head[1], head[2], head[3]
        if ver != 0x05 or rsv != RSV:
            await self._send_reply(REP_GENERAL_FAILURE, "0.0.0.0", 0)
            raise ConnectionError("bad request header")

        if atyp == ADDR_IPV4:
            b = await _read_exactly(self.reader, 4)
            host = ".".join(str(x) for x in b)
        elif atyp == ADDR_DOMAIN:
            l = (await _read_exactly(self.reader, 1))[0]
            b = await _read_exactly(self.reader, l)
            host = b.decode("utf-8", errors="replace")
        elif atyp == ADDR_IPV6:
            b = await _read_exactly(self.reader, 16)
            host = ":".join(f"{(b[i] << 8) | b[i + 1]:04x}" for i in range(0, 16, 2))
        else:
            await self._send_reply(REP_ATYP_UNSUPPORTED, "0.0.0.0", 0)
            raise ConnectionError(f"unknown ATYP 0x{atyp:02x}")

        pbytes = await _read_exactly(self.reader, 2)
        port = struct.unpack("!H", pbytes)[0]

        if cmd != CMD_CONNECT:
            await self._send_reply(REP_CMD_UNSUPPORTED, "0.0.0.0", port)
            raise ConnectionError(f"unsupported CMD 0x{cmd:02x}")

        try:
            tr, tw = await asyncio.wait_for(
                self.connector(host, port), timeout=self.config.idle_timeout
            )
        except asyncio.TimeoutError:
            await self._send_reply(REP_TTL_EXPIRED, "0.0.0.0", port)
            raise
        except OSError as e:
            log.info("[%s] upstream connect %s:%d failed: %s", self.peer, host, port, e)
            if e.errno in (111,):  # ECONNREFUSED
                await self._send_reply(REP_REFUSED, "0.0.0.0", port)
            elif e.errno in (101,):  # ENETUNREACH
                await self._send_reply(REP_NET_UNREACHABLE, "0.0.0.0", port)
            elif e.errno in (113,):  # EHOSTUNREACH
                await self._send_reply(REP_HOST_UNREACHABLE, "0.0.0.0", port)
            else:
                await self._send_reply(REP_GENERAL_FAILURE, "0.0.0.0", port)
            raise

        try:
            bnd = tw.get_extra_info("sockname") or ("0.0.0.0", 0)
            bnd_host = bnd[0] if isinstance(bnd[0], str) else "0.0.0.0"
            bnd_port = int(bnd[1])
        except Exception:
            bnd_host, bnd_port = "0.0.0.0", 0
        await self._send_reply(REP_SUCCESS, bnd_host, bnd_port)
        await self._relay(tr, tw)

    async def _send_reply(self, rep: int, bnd_host: str, bnd_port: int) -> None:
        try:
            import ipaddress
            ip = ipaddress.ip_address(bnd_host)
            if isinstance(ip, ipaddress.IPv4Address):
                atyp = ADDR_IPV4
                addr_bytes = ip.packed
            else:
                atyp = ADDR_IPV6
                addr_bytes = ip.packed
        except ValueError:
            atyp = ADDR_DOMAIN
            b = bnd_host.encode("utf-8")
            if len(b) > 255:
                bnd_host = ""
                b = b""
            addr_bytes = bytes([len(b), *b])
        port_bytes = struct.pack("!H", bnd_port)
        self.writer.write(bytes([0x05, rep, RSV, atyp, *addr_bytes, *port_bytes]))
        await self.writer.drain()

    async def _relay(
        self,
        upstream_r: asyncio.StreamReader,
        upstream_w: asyncio.StreamWriter,
    ) -> None:
        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    chunk = await src.read(8192)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                pass
            except Exception:
                log.exception("[%s] pipe error", self.peer)
            finally:
                try:
                    dst.close()
                except Exception:
                    pass

        try:
            await asyncio.wait_for(
                asyncio.gather(
                    pipe(self.reader, upstream_w),
                    pipe(upstream_r, self.writer),
                    return_exceptions=True,
                ),
                timeout=self.config.idle_timeout,
            )
        except asyncio.TimeoutError:
            log.info("[%s] relay idle timeout %.1fs", self.peer, self.config.idle_timeout)
        finally:
            for w in (upstream_w, self.writer):
                try:
                    w.close()
                    await w.wait_closed()
                except Exception:
                    pass