"""TLS 1.3 contexts. Both sides must present a certificate from the private CA."""

from __future__ import annotations

import ssl
from pathlib import Path


def _context(protocol: int, ca: str | Path, cert: str | Path, key: str | Path) -> ssl.SSLContext:
    context = ssl.SSLContext(protocol)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca))
    context.load_cert_chain(str(cert), str(key))
    return context


def server_context(ca: str | Path, cert: str | Path, key: str | Path) -> ssl.SSLContext:
    return _context(ssl.PROTOCOL_TLS_SERVER, ca, cert, key)


def client_context(ca: str | Path, cert: str | Path, key: str | Path) -> ssl.SSLContext:
    # PROTOCOL_TLS_CLIENT keeps host name and IP address checks enabled.
    return _context(ssl.PROTOCOL_TLS_CLIENT, ca, cert, key)
