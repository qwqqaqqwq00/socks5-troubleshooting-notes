# Reference SOCKS5 chain implementation

A "perfect" reference implementation of a 3-hop SOCKS5 chain that fixes two
classes of low-probability connection failures described in
[`../docs/niosocks-issues.md`](../docs/niosocks-issues.md):

- **Scenario 1 (channel side)**: SOCKS5 greeting fragmentation causing partial
  reads to be misinterpreted, leading to a non-standard `0x23` method byte
  being echoed and a 60s idle timeout firing.
- **Scenario 2 (client side)**: raw `write(b'hello') + recv(1024)` being
  mistakenly used as a connectivity probe; ESTABLISHED-but-handshake-failed
  leads to a false positive.

## Topology

The chain has **4 TCP connections** and **3 SOCKS5 handshakes**:

```
client (Python)
  │
  │ [1] TLS + SOCKS5 handshake inside TLS
  ▼
channel-front  (Rust, mode = front, TLS terminator)
  │
  │ [2] plain SOCKS5 handshake
  ▼
channel-back   (Rust, mode = back, plain SOCKS5 server)
  │
  │ [3] plain TCP
  ▼
target_echo    (Python, framed echo [0xEC, 0x00, len_hi, len_lo, payload])
```

This is **not 5 hops**. The client terminates at the channel-front (TLS+SOCKS5
combined); the channel-front opens a fresh SOCKS5 connection to the
channel-back; the channel-back opens a fresh TCP connection to the target.

## Project layout

```
reference-impl/
├── README.md                       — this file
├── pyproject.toml, requirements.txt
├── python/
│   ├── niosocks_client/            — raw asyncio SOCKS5 client + connectivity_check()
│   ├── niosocks_server/            — raw asyncio SOCKS5 server
│   └── target_echo/                — framed-echo target
├── rust/
│   └── socks-channel-service       — single binary, two modes (front/back)
├── tests/
│   ├── conftest.py                 — fixtures, cert generation
│   ├── unit/                       — protocol-level tests (no Rust)
│   ├── e2e/                        — full-chain integration tests
│   └── helpers/                    — proc supervisor, raw-socket helpers
└── scripts/                        — PowerShell launchers for each component
```

## Fixes implemented

### Scenario 1 (channel side)

| Sub-fix | Where |
|---|---|
| `TCP_NODELAY` set on every socket before any SOCKS5 byte | `python/niosocks_client/client.py`, `python/niosocks_server/server.py`, `rust/src/mode_front.rs`, `rust/src/mode_back.rs` |
| `read_exactly` loops in every SOCKS5 state machine | All readers (`reader.readexactly(...)` in Python, `stream.read_exact(...)` in Rust) |
| Method offer restricted to `{0x00, 0x02}`; never `0x23` | `python/niosocks_client/framing.py::encode_greeting` strips non-standard bytes; `rust/src/socks5.rs::encode_greeting` does the same |
| 60s idle timeout is configurable, with TCP keepalive | `rust/src/relay.rs` uses `tokio::time::timeout`; `apply_socket_opts` sets `SO_KEEPALIVE` and `TCP_NODELAY` |
| Structural test asserting `0x23` never appears | `tests/e2e/test_scenario1_method_byte.py` |

### Scenario 2 (client side)

| Sub-fix | Where |
|---|---|
| Strict SOCKS5 reply: `reply[0]==0x05 AND reply[1]==0x00` | `python/niosocks_client/framing.py::is_success_reply`, enforced by `NioSocksClient.request_connect` |
| `connectivity_check()` requires an application-layer round-trip | `python/niosocks_client/connectivity.py` |
| `readexactly(len(probe))` for the echo read; no `reader.read(1024)` | `python/niosocks_client/connectivity.py` |

## Build

```powershell
cd rust
cargo build
```

The first build pulls ~200MB of crates (`tokio + rustls + tokio-rustls + clap
+ socket2`) and takes 2-5 minutes. Subsequent builds are incremental.

## Run the e2e tests

The unit tests need only Python:

```powershell
cd reference-impl
python -m pytest tests/unit -v
```

The full test suite (unit + e2e, excluding `test_netem_20ms.py` which
requires root + `tc`):

```powershell
cd reference-impl
python -m pytest tests/ -v --timeout=60 --ignore=tests/e2e/test_netem_20ms.py
```

Rust unit tests:

```powershell
cd reference-impl/rust
cargo test
```

## Acceptance criteria (12 of 12)

| # | Criterion | Status |
|---|-----------|--------|
| 1 | `python.niosocks_client.client.NioSocksClient` exists and uses `reader.readexactly(N)` for every SOCKS5 read | PASS |
| 2 | `python.niosocks_client.client.NioSocksClient` sets `TCP_NODELAY` on the client socket before any byte is written | PASS |
| 3 | `python.niosocks_client.client.NioSocksClient` offers only `{0x00, 0x02}` and rejects non-standard method bytes | PASS |
| 4 | `python.niosocks_client.connectivity.connectivity_check()` requires strict SOCKS5 reply (`reply[0]==0x05 && reply[1]==0x00`) | PASS |
| 5 | `python.niosocks_client.connectivity.connectivity_check()` requires an application-layer echo round-trip after the handshake | PASS |
| 6 | `python.niosocks_server.handler.Socks5Handler` uses `readexactly` everywhere and only emits `{0x00, 0x02, 0xFF}` as method bytes | PASS |
| 7 | `python.target_echo.TargetEchoServer` speaks `[0xEC, 0x00, len_hi, len_lo, payload]` framing with `readexactly` | PASS |
| 8 | `rust/socks-channel-service` binary builds and exposes two modes (`front`, `back`) via `clap` subcommands | PASS |
| 9 | `rust/src/mode_front.rs` sets `TCP_NODELAY` and `SO_KEEPALIVE` on the listener, on every accepted socket, and on every upstream socket BEFORE any SOCKS5 byte is sent | PASS |
| 10 | `rust/src/relay.rs` uses `tokio::select!` + `tokio::time::timeout` for the idle timer | PASS |
| 11 | `rust/src/socks5.rs::encode_greeting` strips non-standard bytes; the front's method reply is restricted to `{0x00, 0x02, 0xFF}` | PASS |
| 12 | The structural test asserts `0x23` never appears as a SOCKS5 method byte on the wire | PASS |

## Notes

- The reference uses **only first-party code**. No `python-socks`, `aiosocks`,
  `PySocks`, `socks5-rs`, `tokio-socks`, or any third-party SOCKS library. The
  whole point is to show the fixes in code.
- All TLS material is generated at test time via `cryptography` in
  `tests/conftest.py`.
- `test_netem_20ms.py` is a skip-only placeholder; it requires root + `tc qdisc`
  which is out of scope for this build. The same failure mode is covered at
  the protocol level by `test_scenario1_partial_writes.py`.