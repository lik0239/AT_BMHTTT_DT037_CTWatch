"""Chuẩn hóa tên miền lấy từ chứng thư và gộp trùng."""

from __future__ import annotations

import codecs
import re

import idna
import pandas as pd
import tldextract

# Dùng bản Public Suffix List đóng gói sẵn trong tldextract -> kết quả không đổi giữa các lần chạy.
# Bật phần private (pages.dev, github.io, web.app...): mỗi subdomain ở đó là một chủ sở hữu riêng.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
_HOST_RE = re.compile(r"^[a-z0-9_\-.]+$")


def to_unicode(label: str) -> str:
    """Giải mã punycode từng nhãn; nhãn không hợp lệ thì giữ nguyên."""
    if "xn--" not in label:
        return label
    try:
        return idna.decode(label)
    except idna.IDNAError:
        try:
            return codecs.decode(label.encode("ascii"), "idna")  # IDNA2003, dễ dãi hơn
        except Exception:
            return label


def normalize_name(raw: str) -> dict | None:
    """Trả về các trường đã chuẩn hóa của một DNS name, hoặc None nếu không phải hostname."""
    name = raw.strip().lower().rstrip(".")
    wildcard = name.startswith("*.")
    if wildcard:
        name = name[2:]
    if not name or not _HOST_RE.match(name) or name.replace(".", "").isdigit():
        return None  # IP, rỗng hoặc ký tự lạ
    ext = _EXTRACT(name)
    if not ext.domain or not ext.suffix:
        return None  # nội bộ (.local), chỉ có hậu tố...
    registered = f"{ext.domain}.{ext.suffix}"
    return {
        "fqdn": name,
        "wildcard": wildcard,
        "registered_domain": registered,
        "suffix": ext.suffix,
        "label_ascii": ext.domain,
        "label": to_unicode(ext.domain),
        "subdomain": ext.subdomain,
        "is_idn": "xn--" in name,
    }


def build_names(certs: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Từ bảng chứng thư -> bảng tên miền duy nhất (mỗi fqdn một dòng).

    Gộp trùng 2 tầng: (1) cùng chứng thư nộp vào nhiều log; (2) cùng fqdn ở nhiều chứng thư.
    Giữ thời điểm CT sớm nhất và danh sách CA/log để phân tích.
    """
    stats = {"entries": len(certs)}
    ok = certs[certs["parse_error"].isna()].copy()
    stats["parse_errors"] = len(certs) - len(ok)
    ok = ok.sort_values("ct_timestamp_ms")
    stats["unique_certs"] = ok["cert_sha256"].nunique()
    stats["cross_log_duplicates"] = len(ok) - stats["unique_certs"]
    ok = ok.drop_duplicates("cert_sha256", keep="first")

    # Chứng thư không có SAN thì dùng CN
    names = ok["dns_names"].where(ok["san_count"] > 0, ok["subject_cn"].map(lambda c: [c] if c else []))
    ex = ok.assign(raw_name=names).explode("raw_name").dropna(subset=["raw_name"])
    stats["name_occurrences"] = len(ex)

    norm = {r: normalize_name(r) for r in ex["raw_name"].unique()}
    ex["n"] = ex["raw_name"].map(norm)
    stats["dropped_non_hostname"] = int(ex["n"].isna().sum())
    ex = ex.dropna(subset=["n"])
    nf = pd.DataFrame(list(ex["n"]), index=ex.index)
    ex = pd.concat([ex[["log", "segment", "ct_timestamp_ms", "issuer_org", "cert_sha256"]], nf], axis=1)

    agg = (
        ex.groupby("fqdn", sort=False)
        .agg(
            registered_domain=("registered_domain", "first"),
            suffix=("suffix", "first"),
            label_ascii=("label_ascii", "first"),
            label=("label", "first"),
            subdomain=("subdomain", "first"),
            is_idn=("is_idn", "first"),
            wildcard=("wildcard", "max"),
            first_ct_ms=("ct_timestamp_ms", "min"),
            n_certs=("cert_sha256", "nunique"),
            issuer_org=("issuer_org", "first"),
            log=("log", "first"),
            segment=("segment", "first"),
        )
        .reset_index()
    )
    stats["unique_fqdn"] = len(agg)
    stats["unique_registered_domains"] = agg["registered_domain"].nunique()
    stats["idn_fqdn"] = int(agg["is_idn"].sum())
    stats["wildcard_fqdn"] = int(agg["wildcard"].sum())
    return agg, stats
