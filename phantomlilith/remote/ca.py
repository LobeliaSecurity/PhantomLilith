"""Private CA for the host. Requires the optional ``cryptography`` package."""

from __future__ import annotations

import csv
import ipaddress
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_CLOCK_SKEW = timedelta(minutes=5)


@dataclass(frozen=True)
class IssuedCertificate:
    cert: Path
    key: Path
    sha256: str


def protect_directory(path: Path) -> None:
    """Allow only the current user, SYSTEM, and administrators."""
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        path.chmod(0o700)
        return
    system = Path(os.environ["SystemRoot"]) / "System32"
    output = subprocess.run(
        [str(system / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    sid = next(csv.reader([output.strip()]))[-1]
    grants = [f"*{item}:(OI)(CI)F" for item in (sid, "S-1-5-18", "S-1-5-32-544")]
    subprocess.run(
        [str(system / "icacls.exe"), str(path), "/inheritance:r", "/grant:r", *grants],
        check=True,
        capture_output=True,
    )


def _write_new(path: Path, data: bytes) -> None:
    with open(path, "xb") as file:
        file.write(data)


def _key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _builder(subject: x509.Name, issuer: x509.Name, public_key, lifetime: timedelta):
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _CLOCK_SKEW)
        .not_valid_after(now + lifetime)
    )


def _key_usage(*, ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not ca,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
    )


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def create_ca(directory: str | Path, *, days: int = 365) -> Path:
    folder = Path(directory)
    protect_directory(folder)
    key = ec.generate_private_key(ec.SECP256R1())
    name = _name("PhantomLilith private CA")
    cert = (
        _builder(name, name, key.public_key(), timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(ca=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _write_new(folder / "ca.key", _key_pem(key))
    _write_new(folder / "ca.pem", cert.public_bytes(serialization.Encoding.PEM))
    return folder / "ca.pem"


def _issue(ca_dir, output, name, usage, lifetime, alternative_names=()) -> IssuedCertificate:
    source, folder = Path(ca_dir), Path(output)
    ca_key = serialization.load_pem_private_key((source / "ca.key").read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate((source / "ca.pem").read_bytes())
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        _builder(_name(name), ca_cert.subject, key.public_key(), lifetime)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(ca=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
    )
    if alternative_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(list(alternative_names)), critical=False
        )
    cert = builder.sign(ca_key, hashes.SHA256())
    protect_directory(folder)
    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    _write_new(key_path, _key_pem(key))
    _write_new(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    return IssuedCertificate(cert_path, key_path, cert.fingerprint(hashes.SHA256()).hex())


def issue_server(
    ca_dir: str | Path,
    output: str | Path,
    name: str,
    ip: str,
    *,
    lifetime: timedelta = timedelta(days=30),
) -> IssuedCertificate:
    names = (x509.IPAddress(ipaddress.ip_address(ip)),)
    return _issue(ca_dir, output, name, ExtendedKeyUsageOID.SERVER_AUTH, lifetime, names)


def issue_client(
    ca_dir: str | Path,
    output: str | Path,
    name: str,
    *,
    lifetime: timedelta = timedelta(days=30),
) -> IssuedCertificate:
    return _issue(ca_dir, output, name, ExtendedKeyUsageOID.CLIENT_AUTH, lifetime)
