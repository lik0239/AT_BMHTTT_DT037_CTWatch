"""Sinh domain giả mạo tổng hợp (có nhãn) để chèn vào luồng CT thật.

Dữ liệu CT thật không có nhãn và rất ít ca giả mạo đúng các thương hiệu đã chọn, nên
recall / precision@k được đo bằng cách chèn các mẫu dương tính có kiểm soát (seeded).
Chỉ sinh CHUỖI tên miền – không đăng ký, không xin chứng thư, không truy cập mạng.
"""

from __future__ import annotations

import random

import idna
import pandas as pd

from .detect import Brand
from .normalize import normalize_name

ATTACK_TYPES = ["typo", "visual_ascii", "homoglyph", "diacritic", "combosquat", "subdomain", "tld_swap"]

KEYBOARD = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij", "i": "uok", "o": "ipl",
    "p": "ol", "a": "qsz", "s": "adwx", "d": "sfec", "f": "dgrv", "g": "fhtb", "h": "gjyn", "j": "hkun",
    "k": "jlim", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
}
VISUAL_ASCII = [("m", "rn"), ("w", "vv"), ("o", "0"), ("l", "1"), ("i", "1"), ("l", "i"), ("i", "l"), ("e", "3")]
HOMOGLYPHS = {"a": "а", "c": "с", "e": "е", "o": "о", "p": "р", "x": "х", "y": "у", "i": "і", "b": "Ь", "n": "ո", "h": "һ", "k": "κ"}
DIACRITICS = {"a": "àáạảãâă", "e": "èéẹẻẽê", "o": "òóọỏõôơ", "i": "ìíịỉĩ", "u": "ùúụủũư", "y": "ỳýỵ", "d": "đ"}
# Một nửa từ ghép là từ khóa phishing, nửa còn lại trung tính -> không thiên vị thành phần ngữ cảnh
PHISH_WORDS = ["login", "verify", "secure", "account", "support", "update", "xacthuc", "khachhang"]
NEUTRAL_WORDS = ["vn", "app", "group", "online", "news", "hcm", "store", "official", "global", "2026", "promo", "info"]
TAIL_WORDS = ["cloud", "net", "web", "host", "data", "link", "zone", "hub", "point", "base", "media", "tech"]
TLDS_COMMON = ["com", "net", "org", "vn", "com.vn", "info"]
TLDS_RISKY = ["top", "xyz", "online", "site", "vip", "shop", "live", "cc", "icu", "click"]


def _tld(rng: random.Random) -> str:
    return rng.choice(TLDS_COMMON if rng.random() < 0.5 else TLDS_RISKY)


def _rand_tail(rng: random.Random) -> str:
    return rng.choice(TAIL_WORDS) + rng.choice(TAIL_WORDS) + str(rng.randint(10, 999))


def _typo(b: str, rng: random.Random) -> str:
    i = rng.randrange(len(b))
    kind = rng.choice(["omission", "insertion", "substitution", "transposition", "repetition"])
    if kind == "omission" and len(b) > 3:
        return b[:i] + b[i + 1 :]
    if kind == "insertion":
        return b[:i] + rng.choice(KEYBOARD.get(b[i], "x")) + b[i:]
    if kind == "transposition" and i < len(b) - 1:
        return b[:i] + b[i + 1] + b[i] + b[i + 2 :]
    if kind == "repetition":
        return b[:i] + b[i] + b[i:]
    return b[:i] + rng.choice(KEYBOARD.get(b[i], "x")) + b[i + 1 :]


def _replace_one(b: str, pairs: list[tuple[str, str]], rng: random.Random) -> str | None:
    opts = [(i, new) for old, new in pairs for i in range(len(b)) if b.startswith(old, i)]
    if not opts:
        return None
    i, new = rng.choice(opts)
    old = next(o for o, n in pairs if n == new and b.startswith(o, i))
    return b[:i] + new + b[i + len(old) :]


def _sub_chars(b: str, table: dict[str, str], rng: random.Random, n: int) -> str | None:
    idx = [i for i, ch in enumerate(b) if ch in table]
    if not idx:
        return None
    s = list(b)
    for i in rng.sample(idx, min(n, len(idx))):
        s[i] = rng.choice(table[s[i]])
    return "".join(s)


def _to_ascii(fqdn_unicode: str) -> str | None:
    try:
        return idna.encode(fqdn_unicode, uts46=True).decode()
    except idna.IDNAError:
        try:
            return fqdn_unicode.encode("idna").decode()
        except UnicodeError:
            return None


def make_one(brand: Brand, attack: str, rng: random.Random) -> str | None:
    b = brand.name
    legit = sorted(brand.legit_domains)[0]
    if attack == "typo":
        lab = _typo(b, rng)
        return None if lab == b else f"{lab}.{_tld(rng)}"
    if attack == "visual_ascii":
        lab = _replace_one(b, VISUAL_ASCII, rng)
        return lab and f"{lab}.{_tld(rng)}"
    if attack == "homoglyph":
        lab = _sub_chars(b, HOMOGLYPHS, rng, rng.choice([1, 1, 2]))
        return lab and f"{lab}.{rng.choice(['com', 'net', 'org', 'top', 'xyz', 'online'])}"
    if attack == "diacritic":
        lab = _sub_chars(b, DIACRITICS, rng, 1)
        return lab and f"{lab}.{rng.choice(['com', 'net', 'vn', 'com.vn', 'top'])}"
    if attack == "combosquat":
        w = rng.choice(PHISH_WORDS if rng.random() < 0.5 else NEUTRAL_WORDS)
        lab = f"{b}-{w}" if rng.random() < 0.6 else f"{w}-{b}"
        return f"{lab}.{_tld(rng)}"
    if attack == "subdomain":
        head = legit if rng.random() < 0.5 else b
        w = rng.choice(PHISH_WORDS + NEUTRAL_WORDS)
        return f"{head}.{w}-{_rand_tail(rng)}.{_tld(rng)}"
    if attack == "tld_swap":
        suf = rng.choice([t for t in TLDS_COMMON + TLDS_RISKY if f"{b}.{t}" not in brand.legit_domains])
        return f"{b}.{suf}"
    raise ValueError(attack)


def generate(brands: list[Brand], seed: int, existing_registered: set[str], per_type: int = 1) -> pd.DataFrame:
    """Sinh per_type mẫu cho mỗi (thương hiệu, kiểu tấn công). Bỏ mẫu trùng tên miền đã có hoặc hợp lệ."""
    rng = random.Random(seed)
    rows, used = [], set(existing_registered)
    for brand in brands:
        for attack in ATTACK_TYPES:
            made, tries = 0, 0
            while made < per_type and tries < 30:
                tries += 1
                fq = make_one(brand, attack, rng)
                fq_ascii = fq and _to_ascii(fq)
                n = fq_ascii and normalize_name(fq_ascii)
                if not n or n["registered_domain"] in used or brand.is_legit(n["registered_domain"], n["label_ascii"]):
                    continue
                used.add(n["registered_domain"])
                rows.append({**n, "brand_true": brand.name, "attack": attack, "fqdn_unicode": fq})
                made += 1
    return pd.DataFrame(rows)
