"""Client tối giản cho CT log RFC 6962 và bộ phân tích entry."""

from __future__ import annotations

import base64
import hashlib
import random
import time
from dataclasses import dataclass

import requests
from cryptography import x509
from cryptography.x509.oid import NameOID

USER_AGENT = "DT037-CTWatch/0.1 (student research, passive read-only)"

X509_ENTRY = 0
PRECERT_ENTRY = 1


class CTLogError(RuntimeError):
    pass


@dataclass
class CTLog:
    name: str
    url: str  # luôn kết thúc bằng "/"
    timeout: float = 30.0
    max_retries: int = 6

    def __post_init__(self) -> None:
        if not self.url.endswith("/"):
            self.url += "/"
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT

    def _get(self, path: str, params: dict | None = None) -> dict:
        delay = 1.0
        for attempt in range(self.max_retries):
            try:
                r = self.session.get(self.url + "ct/v1/" + path, params=params, timeout=self.timeout)
                if r.status_code == 200:
                    return r.json()
                if r.status_code not in (429, 500, 502, 503, 504):
                    raise CTLogError(f"{self.name} {path} HTTP {r.status_code}: {r.text[:200]}")
            except (requests.ConnectionError, requests.Timeout):
                pass
            # backoff lũy thừa + jitter, tôn trọng giới hạn của server
            time.sleep(delay + random.random())
            delay = min(delay * 2, 60)
        raise CTLogError(f"{self.name} {path} thất bại sau {self.max_retries} lần thử")

    def get_sth(self) -> dict:
        return self._get("get-sth")

    def get_entries(self, start: int, end: int) -> list[dict]:
        """Trả về entry từ start (có thể ít hơn yêu cầu – server tự giới hạn batch)."""
        entries = self._get("get-entries", {"start": start, "end": end}).get("entries", [])
        if not entries:
            raise CTLogError(f"{self.name} get-entries {start}-{end} trả về rỗng")
        return entries


def _read_u24(buf: bytes, pos: int) -> bytes:
    n = int.from_bytes(buf[pos : pos + 3], "big")
    return buf[pos + 3 : pos + 3 + n]


def _name_attr(name: x509.Name, oid) -> str | None:
    attrs = name.get_attributes_for_oid(oid)
    return str(attrs[0].value) if attrs else None


def entry_digest(entry: dict) -> bytes:
    """Băm byte gốc của entry – không phụ thuộc thư viện, dùng làm checksum tái lập."""
    return hashlib.sha256(
        base64.b64decode(entry["leaf_input"]) + base64.b64decode(entry["extra_data"])
    ).digest()


def parse_entry(index: int, entry: dict) -> dict:
    """Phân tích một entry get-entries thành bản ghi phẳng.

    MerkleTreeLeaf: version(1) | leaf_type(1) | timestamp(8) | entry_type(2) | ...
    - x509_entry: chứng thư nằm trong leaf_input.
    - precert_entry: pre-certificate đầy đủ nằm ở đầu extra_data (PrecertChainEntry).
    """
    leaf = base64.b64decode(entry["leaf_input"])
    extra = base64.b64decode(entry["extra_data"])
    ct_ts = int.from_bytes(leaf[2:10], "big")
    entry_type = int.from_bytes(leaf[10:12], "big")
    rec: dict = {
        "index": index,
        "ct_timestamp_ms": ct_ts,
        "entry_type": "cert" if entry_type == X509_ENTRY else "precert",
        "parse_error": None,
    }
    try:
        if entry_type == X509_ENTRY:
            der = _read_u24(leaf, 12)
        elif entry_type == PRECERT_ENTRY:
            der = _read_u24(extra, 0)
        else:
            raise ValueError(f"entry_type lạ: {entry_type}")
        cert = x509.load_der_x509_certificate(der)
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            dns_names = san.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            dns_names = []
        rec.update(
            cert_sha256=hashlib.sha256(der).hexdigest(),
            serial=format(cert.serial_number, "x"),
            not_before=cert.not_valid_before_utc,
            not_after=cert.not_valid_after_utc,
            issuer_cn=_name_attr(cert.issuer, NameOID.COMMON_NAME),
            issuer_org=_name_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
            subject_cn=_name_attr(cert.subject, NameOID.COMMON_NAME),
            dns_names=dns_names,
            san_count=len(dns_names),
        )
    except Exception as exc:  # chứng thư lỗi định dạng vẫn được ghi nhận để thống kê
        rec["parse_error"] = f"{type(exc).__name__}: {exc}"[:300]
    return rec
