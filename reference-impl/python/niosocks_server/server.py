from __future__ import annotations

import asyncio
import logging
import socket
from typing import Awaitable, Callable, Optional

from .handler import (
    Socks5Config,
    Socks5Handler,
    Connector,
)

log = logging.getLogger("niosocks_server")


class Socks5Server:
    """Async SOCKS5 server bound to a host:port.

    Listens for inbound TCP, sets TCP_NODELAY+SO_KEEPALIVE on the listener,
    and dispatches each connection to a Socks5Handler.
    """

    def __init__(
        self,
        host: str,
        port: int,
        *,
        config: Optional[Socks5Config] = None,
        connector: Optional[Connector] = None,
    ):
        self.host = host
        self.port = port
        self.config = config or Socks5Config()
        self.connector = connector or _default_connector
        self._server: Optional[asyncio.base_events.Server] = None

    async def start(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setblocking(False)
        sock.bind((self.host, self.port))
        sock.listen(128)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)

        actual_port = sock.getsockname()[1]
        self._server = await asyncio.start_server(
            self._on_client, sock=sock
        )
        log.info("SOCKS5 listening on %s:%d", self.host, actual_port)
        return actual_port

    async def _on_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError:
                pass
        handler = Socks5Handler(
            reader, writer, config=self.config, connector=self.connector
        )
        try:
            await handler.handle()
        except Exception:
            log.exception("connection handler crashed")

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None


async def _default_connector(host: str, port: int):
    return await asyncio.open_connection(host, port)


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    server = Socks5Server("127.0.0.1", 1080)
    await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())