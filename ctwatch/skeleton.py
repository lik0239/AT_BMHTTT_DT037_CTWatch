"""'Skeleton' thị giác: đưa chuỗi về dạng mà mắt người khó phân biệt.

Dựa trên ý tưởng UTS #39 (confusable detection): mọi ký tự Unicode trông giống
một chữ/số Latin được ánh xạ về chữ đó; dấu tiếng Việt bị lược; thêm vài phép gấp
ASCII hay gặp trong typosquatting (rn->m, vv->w, 0->o, 1/i->l...).
Hai chuỗi có cùng skeleton = trông gần như giống hệt nhau.
"""

from __future__ import annotations

import unicodedata
from functools import lru_cache

from confusable_homoglyphs import confusables

_ASCII_TARGETS = set("abcdefghijklmnopqrstuvwxyz0123456789")


def _build_char_map() -> dict[str, str]:
    m: dict[str, str] = {}
    for ch, glyphs in confusables.confusables_data.items():
        if len(ch) != 1 or ch.isascii():
            continue
        for g in glyphs:
            c = g["c"].lower()
            if len(c) == 1 and c in _ASCII_TARGETS:
                m[ch] = c
                break
    m.update({"đ": "d", "Đ": "d", "ı": "i", "ł": "l", "ø": "o"})
    return m


CHAR_MAP = _build_char_map()
MULTI_FOLDS = [("rn", "m"), ("vv", "w")]
SINGLE_FOLDS = str.maketrans({"0": "o", "1": "l", "i": "l", "3": "e", "5": "s", "-": None, "_": None})


@lru_cache(maxsize=1_000_000)
def skeleton(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).lower()
    out = []
    for ch in s:
        if ch.isascii():
            out.append(ch)
        elif ch in CHAR_MAP:
            out.append(CHAR_MAP[ch])
        else:
            base = "".join(c for c in unicodedata.normalize("NFKD", ch) if not unicodedata.combining(c))
            out.append(CHAR_MAP.get(base, base))
    s = "".join(out)
    for a, b in MULTI_FOLDS:
        s = s.replace(a, b)
    return s.translate(SINGLE_FOLDS)


def is_mixed_or_confusable(label: str) -> bool:
    """Nhãn chứa ký tự không phải ASCII mà skeleton lại thuần ASCII -> nghi homograph."""
    return not label.isascii() and skeleton(label).isascii()
