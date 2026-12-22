"""Kiểm thử parse_entry bằng chứng thư tự sinh (không cần mạng)."""

import base64
import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ctwatch.ctlog import parse_entry  # noqa: E402

TS = 1_792_000_000_000


def make_cert(names=("example.com", "www.example.com")) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .issuer_name(x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA Org"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Test CA"),
        ]))
        .public_key(key.public_key())
        .serial_number(0xABC)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=90))
    )
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def u24(b: bytes) -> bytes:
    return len(b).to_bytes(3, "big") + b


def leaf(entry_type: int, body: bytes) -> bytes:
    return b"\x00\x00" + TS.to_bytes(8, "big") + entry_type.to_bytes(2, "big") + body + b"\x00\x00"


def enc(leaf_input: bytes, extra: bytes) -> dict:
    return {"leaf_input": base64.b64encode(leaf_input).decode(), "extra_data": base64.b64encode(extra).decode()}


def test_x509_entry():
    der = make_cert()
    rec = parse_entry(7, enc(leaf(0, u24(der)), u24(b"")))
    assert rec["parse_error"] is None
    assert rec["entry_type"] == "cert"
    assert rec["index"] == 7 and rec["ct_timestamp_ms"] == TS
    assert rec["dns_names"] == ["example.com", "www.example.com"]
    assert rec["issuer_cn"] == "Test CA" and rec["issuer_org"] == "Test CA Org"
    assert rec["serial"] == "abc"


def test_precert_entry_reads_extra_data():
    der = make_cert(("xn--vetcombank-x2i.com",))
    tbs_placeholder = b"\x00" * 32 + u24(b"tbs")
    rec = parse_entry(1, enc(leaf(1, tbs_placeholder), u24(der) + u24(b"")))
    assert rec["parse_error"] is None
    assert rec["entry_type"] == "precert"
    assert rec["dns_names"] == ["xn--vetcombank-x2i.com"]


def test_malformed_entry_is_recorded_not_raised():
    rec = parse_entry(2, enc(leaf(0, u24(b"not a certificate")), b""))
    assert rec["parse_error"]
