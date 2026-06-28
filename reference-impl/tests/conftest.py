"""Pytest configuration: shared fixtures, cert generation, event-loop policy.

The fixtures spin up the full chain (target_echo -> niosocks_server ->
socks-channel-service front+back) as separate processes. All TLS material is
generated fresh per test session by `cryptography`.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Iterator, Optional, Tuple

import pytest

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
CERTS = TESTS / "certs"
PYTHON = ROOT / "python"
SCRIPTS = ROOT / "scripts"
RUST_BIN = ROOT / "rust" / "target" / "debug" / ("socks-channel-service.exe" if os.name == "nt" else "socks-channel-service")


def _ensure_certs_dir() -> Path:
    CERTS.mkdir(parents=True, exist_ok=True)
    return CERTS


def _generate_self_signed_cert(cert_path: Path, key_path: Path, san_dns: str = "localhost") -> None:
    """Generate a self-signed cert + key for the channel-front TLS listener."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, san_dns),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(san_dns),
                x509.DNSName("localhost"),
                x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


@pytest.fixture(scope="session", autouse=True)
def _ensure_certs() -> Iterator[None]:
    _ensure_certs_dir()
    cert_path = CERTS / "channel.pem"
    key_path = CERTS / "channel.key"
    if not cert_path.exists() or not key_path.exists():
        _generate_self_signed_cert(cert_path, key_path)
    yield


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def free_port() -> int:
    return _free_port()


@pytest.fixture
def free_ports():
    """Yield a callable that returns a fresh port each call."""
    used = set()
    def get():
        for _ in range(50):
            p = _free_port()
            if p not in used:
                used.add(p)
                return p
            time.sleep(0.01)
        return _free_port()
    return get


@pytest.fixture(scope="session")
def cargo_binary() -> Path:
    if not RUST_BIN.exists():
        raise RuntimeError(
            f"rust binary not built at {RUST_BIN}; run 'cd rust && cargo build' first"
        )
    return RUST_BIN


def make_py_path() -> str:
    return str(ROOT)


@pytest.fixture(scope="session")
def py_path() -> str:
    return make_py_path()