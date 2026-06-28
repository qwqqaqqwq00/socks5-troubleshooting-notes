from __future__ import annotations

import asyncio
import logging
import socket
import struct
from typing import Optional

log = logging.getLogger("target_echo")

ECHO_MAGIC = bytes([0xEC, 0x00])
MAX_PROBE = 64 * 1024


class TargetEchoServer:
    """TCP echo target that speaks the [0xEC,0x00,len_hi,len_lo,payload] framing."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port
        self._server: Optional[asyncio.base_events.Server] = None

    async def start(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setblocking(False)
        sock.bind((self.host, self.port))
        sock.listen(64)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._server = await asyncio.start_server(self._on_client, sock=sock)
        bound = sock.getsockname()[1]
        log.info("target echo listening on %s:%d", self.host, bound)
        return bound

    async def _on_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        try:
            await self._serve_one(reader, writer)
        except Exception:
            log.exception("echo client error")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _serve_one(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        while True:
            try:
                head = await reader.readexactly(4)
            except asyncio.IncompleteReadError:
                return
            if head[:2] != ECHO_MAGIC:
                writer.write(b"\xEC\xFF\x00\x00")
                await writer.drain()
                return
            length = struct.unpack("!H", head[2:4])[0]
            if length == 0 or length > MAX_PROBE:
                writer.write(b"\xEC\xFE\x00\x00")
                await writer.drain()
                return
            try:
                payload = await reader.readexactly(length)
            except asyncio.IncompleteReadError:
                return
            writer.write(head + payload)
            await writer.drain()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None


async def run_echo_server(host: str = "127.0.0.1", port: int = 0) -> TargetEchoServer:
    server = TargetEchoServer(host, port)
    await server.start()
    return server


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    asyncio.run(run_echo_server("127.0.0.1", 0))