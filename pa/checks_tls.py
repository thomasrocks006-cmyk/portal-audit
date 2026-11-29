"""TLS checks: protocol support, cipher, certificate.

Uses Python's ssl module for the handshake and the openssl binary for
certificate detail, so no third-party library is needed.
"""
from __future__ import annotations

import os
import re
import socket
import ssl
import subprocess
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import catalog

PROTOCOLS = [
    ("TLS 1.0", ssl.TLSVersion.TLSv1),
    ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
    ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
]
WEAK_CIPHER = re.compile(r"(RC4|3DES|DES|EXPORT|NULL|MD5|anon)", re.I)
CBC_CIPHER = re.compile(r"_CBC_", re.I)


def run(ctx) -> list:
    p = urlparse(ctx.cfg.base_url)
    if p.scheme != "https":
        return []
    host = p.hostname
    port = p.port or 443
    out = []
    out += protocol_support(ctx, host, port)
    out += cipher_and_cert(ctx, host, port)
    out += certificate_detail(ctx, host, port)
    return out


def _handshake(host, port, version=None, ciphers=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
    if ciphers:
        try:
            ctx.set_ciphers(ciphers)
        except ssl.SSLError:
            pass
    with socket.create_connection((host, port), timeout=12) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version(), tls.cipher(), tls.getpeercert(binary_form=True)


def protocol_support(ctx, host, port):
    supported = []
    errors = {}
    for label, version in PROTOCOLS:
        try:
            _handshake(host, port, version)
            supported.append(label)
        except Exception as exc:
            errors[label] = str(exc)[:80]
    deprecated = [p for p in supported if p in ("TLS 1.0", "TLS 1.1")]
    if deprecated:
        return [catalog.make("TLS-PROTO", f"https://{host}:{port}", supported=supported,
                             deprecated=deprecated, errors=errors)]
    return []


def cipher_and_cert(ctx, host, port):
    out = []
    try:
        version, cipher, pem = _handshake(host, port)
    except Exception as exc:
        return out
    name, proto, bits = (cipher or ("", "", 0))
    if WEAK_CIPHER.search(name or "") or CBC_CIPHER.search(name or "") or (bits and bits < 128):
        out.append(catalog.make("TLS-CIPHER", f"https://{host}:{port}", cipher=name, protocol=proto, bits=bits))
    return out


def certificate_detail(ctx, host, port):
    out = []
    try:
        _, _, pem = _handshake(host, port)
    except Exception:
        return out
    if not pem:
        return out
    path = os.path.join(ctx.artefacts, f"cert-{host}.pem")
    with open(path, "wb") as handle:
        handle.write(ssl.DER_cert_to_PEM_cert(pem).encode())
    try:
        text = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-text", "-dates"],
                              capture_output=True, text=True, timeout=20).stdout
    except Exception:
        return out
    with open(path + ".txt", "w") as handle:
        handle.write(text)
    out += _cert_findings(ctx, host, port, text)
    return out


def _cert_findings(ctx, host, port, text):
    out = []
    url = f"https://{host}:{port}"
    not_after = ""
    m = re.search(r"notAfter=(.+)", text)
    if m:
        not_after = m.group(1).strip()
    days = None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            expiry = datetime.strptime(not_after, fmt).replace(tzinfo=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            break
        except ValueError:
            continue
    if days is not None and days < 30:
        out.append(catalog.make("TLS-CERT-EXPIRY", url, not_after=not_after, days=days))
    key = re.search(r"Public-Key:\s*\((\d+) bit\)", text)
    sig = re.search(r"Signature Algorithm:\s*(\S+)", text)
    signature = sig.group(1) if sig else ""
    bits = int(key.group(1)) if key else 0
    weak = False
    if bits:
        if "ecdsa" in signature.lower() or "ed25519" in signature.lower():
            weak = bits < 256
        else:
            weak = bits < 2048
    if weak:
        out.append(catalog.make("TLS-KEY", url, key_bits=bits, signature=signature))
    if signature and any(t in signature.lower() for t in ("md5", "sha1")):
        out.append(catalog.make("TLS-KEY", url, key_bits=bits, signature=signature))
    issuer = re.search(r"Issuer:\s*(.+)", text)
    subject = re.search(r"Subject:\s*(.+)", text)
    try:
        with open(os.path.join(ctx.artefacts, f"cert-{host}.pem.txt"), "a") as handle:
            handle.write(f"\n# parsed: days={days} issuer={issuer.group(1) if issuer else ''}\n")
    except Exception:
        pass
    return out
