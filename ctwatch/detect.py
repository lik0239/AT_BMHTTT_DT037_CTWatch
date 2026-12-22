"""Bộ phát hiện domain look-alike: baseline và biến thể CTWatch.

Đầu vào: bảng tên miền đã chuẩn hóa (normalize.build_names).
Đầu ra: bảng cảnh báo (fqdn, brand, score, reason) – score trong (0, 1].
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd
from rapidfuzz import process
from rapidfuzz.distance import DamerauLevenshtein

from .skeleton import is_mixed_or_confusable, skeleton

PHISH_KEYWORDS = (
    "login", "signin", "logon", "verify", "verification", "secure", "security", "account", "update",
    "auth", "wallet", "otp", "support", "unlock", "recover", "confirm", "billing", "payment", "refund",
    "dangnhap", "xacthuc", "xacminh", "taikhoan", "khachhang", "hoantien", "nhanqua", "khuyenmai",
)
RISKY_SUFFIXES = {
    "top", "xyz", "icu", "shop", "click", "online", "site", "live", "buzz", "cc", "vip", "info", "cfd",
    "sbs", "lol", "monster", "quest", "support", "rest", "bond", "store", "fun", "life", "work",
}
_TOKEN_SPLIT = re.compile(r"[-_.0-9]+")


@dataclass(frozen=True)
class Brand:
    name: str
    sector: str
    legit_domains: frozenset[str]
    any_suffix: bool = False

    @property
    def skel(self) -> str:
        return skeleton(self.name)

    @property
    def short(self) -> bool:
        return len(self.name) <= 4

    def is_legit(self, registered_domain: str, label_ascii: str) -> bool:
        return registered_domain in self.legit_domains or (self.any_suffix and label_ascii == self.name)


def load_brands(path: Path) -> list[Brand]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return [
        Brand(b["name"], b.get("sector", ""), frozenset(b["legit_domains"]), b.get("any_suffix", False))
        for b in data["brands"]
    ]


def edit_threshold(n: int) -> int:
    """Khoảng cách tối đa chấp nhận theo độ dài thương hiệu: 3–7 ký tự: 1; 8–12: 2; >=13: 3."""
    return max(1, round(0.2 * n))


def _best_edit(queries: list[str], targets: list[str], brands: list[Brand], short_guard: bool) -> pd.DataFrame:
    """Khoảng cách Damerau–Levenshtein nhỏ nhất (đã chuẩn hóa) của mỗi query tới các thương hiệu."""
    if not queries:
        return pd.DataFrame(columns=["q", "bi", "dist", "s"])
    d = process.cdist(queries, targets, scorer=DamerauLevenshtein.distance, score_cutoff=4, workers=-1, dtype=np.int32)
    lens = np.array([len(t) for t in targets])
    thr = np.array([0 if (short_guard and b.short) else edit_threshold(len(b.name)) for b in brands])
    ok = d <= thr
    sim = np.where(ok, 1.0 - d / lens, -1.0)
    bi = sim.argmax(axis=1)
    best = sim[np.arange(len(queries)), bi]
    keep = best > 0
    return pd.DataFrame(
        {"q": np.array(queries, dtype=object)[keep], "bi": bi[keep], "dist": d[np.arange(len(queries)), bi][keep], "s": best[keep]}
    )


def baseline(names: pd.DataFrame, brands: list[Brand]) -> pd.DataFrame:
    """Baseline: Damerau–Levenshtein trên nhãn đăng ký dạng ASCII (punycode giữ nguyên), không xét ngữ cảnh."""
    labels = names["label_ascii"].unique().tolist()
    best = _best_edit(labels, [b.name for b in brands], brands, short_guard=False)
    m = names[["fqdn", "registered_domain", "label_ascii"]].merge(best, left_on="label_ascii", right_on="q")
    m["brand"] = [brands[i].name for i in m["bi"]]
    legit = [brands[i].is_legit(r, l) for i, r, l in zip(m["bi"], m["registered_domain"], m["label_ascii"])]
    m = m[~np.array(legit, dtype=bool)]
    m["reason"] = "edit_ascii(d=" + m["dist"].astype(str) + ")"
    return m.rename(columns={"s": "score"})[["fqdn", "brand", "score", "reason"]].reset_index(drop=True)


@dataclass
class CTWatchConfig:
    use_skeleton: bool = True   # gấp homoglyph/Unicode/rn->m...
    use_token: bool = True      # thương hiệu nằm trong nhãn có ghép từ (combosquatting)
    use_subdomain: bool = True  # thương hiệu nằm ở subdomain của tên miền lạ
    use_context: bool = True    # từ khóa phishing, TLD rủi ro, IDN đáng ngờ
    short_guard: bool = True    # thương hiệu <=4 ký tự chỉ khớp chính xác
    weights: dict = field(default_factory=lambda: {
        "token": 0.90, "token_fuzzy": 0.80, "substring": 0.80, "subdomain": 0.75,
        "kw": 0.08, "risky_tld": 0.05, "idn": 0.10,
    })


def ctwatch(names: pd.DataFrame, brands: list[Brand], cfg: CTWatchConfig | None = None) -> pd.DataFrame:
    cfg = cfg or CTWatchConfig()
    w = cfg.weights
    norm = skeleton if cfg.use_skeleton else (lambda s: s)
    bskel = [norm(b.name) for b in brands]
    by_skel = {s: i for i, s in enumerate(bskel)}
    cand: dict[tuple[str, int], tuple[float, str]] = {}  # (fqdn, brand_idx) -> (score, reason)

    def offer(fqdn: str, bi: int, score: float, reason: str) -> None:
        if score > cand.get((fqdn, bi), (0.0, ""))[0]:
            cand[(fqdn, bi)] = (score, reason)

    lab_col = "label" if cfg.use_skeleton else "label_ascii"
    uniq = names[lab_col].unique().tolist()
    lab2key = {l: norm(l) for l in uniq}

    # (1) Nhãn đăng ký giống thương hiệu (edit distance trên skeleton)
    keys = sorted(set(lab2key.values()))
    best = _best_edit(keys, bskel, brands, cfg.short_guard).set_index("q")
    by_label = names.groupby(lab_col)["fqdn"].apply(list)
    for lab, key in lab2key.items():
        if key in best.index:
            r = best.loc[key]
            for f in by_label[lab]:
                offer(f, int(r["bi"]), float(r["s"]), f"edit_skel(d={int(r['dist'])})")

    # (2) Thương hiệu là một token / chuỗi con của nhãn đăng ký (combosquatting)
    if cfg.use_token:
        fuzzy_pool = [i for i, b in enumerate(brands) if len(b.name) >= 6]
        for lab in uniq:
            toks = [norm(t) for t in _TOKEN_SPLIT.split(lab) if t]
            if len(toks) < 2 and not any(len(bskel[i]) >= 5 and bskel[i] in lab2key[lab] for i in fuzzy_pool):
                continue  # nhãn một token đã được (1) xử lý
            hits: list[tuple[int, float, str]] = []
            for t in toks:
                if t in by_skel:
                    hits.append((by_skel[t], w["token"], "token"))
                elif len(t) >= 6:
                    for i in fuzzy_pool:
                        if abs(len(t) - len(bskel[i])) <= 1 and DamerauLevenshtein.distance(t, bskel[i], score_cutoff=1) <= 1:
                            hits.append((i, w["token_fuzzy"], "token_fuzzy"))
            key = lab2key[lab]
            for i, b in enumerate(brands):
                if len(bskel[i]) >= 5 and bskel[i] in key and bskel[i] != key:
                    hits.append((i, w["substring"], "substring"))
            for f in by_label[lab]:
                for i, s, why in hits:
                    offer(f, i, s, why)

    # (3) Thương hiệu xuất hiện ở subdomain (vd. vietcombank.com.vn.verify-xyz.top)
    if cfg.use_subdomain:
        sub = names[names["subdomain"] != ""]
        for f, subd in zip(sub["fqdn"], sub["subdomain"]):
            for t in _TOKEN_SPLIT.split(subd):
                if t and norm(t) in by_skel:
                    offer(f, by_skel[norm(t)], w["subdomain"], "subdomain")

    if not cand:
        return pd.DataFrame(columns=["fqdn", "brand", "score", "reason"])
    al = pd.DataFrame([(f, bi, s, why) for (f, bi), (s, why) in cand.items()], columns=["fqdn", "bi", "score", "reason"])
    al = al.merge(names[["fqdn", "registered_domain", "label_ascii", "label", "suffix", "is_idn"]], on="fqdn")
    legit = [brands[i].is_legit(r, l) for i, r, l in zip(al["bi"], al["registered_domain"], al["label_ascii"])]
    al = al[~np.array(legit, dtype=bool)].copy()
    if al.empty:
        return pd.DataFrame(columns=["fqdn", "brand", "score", "reason"])

    # Thương hiệu ngắn ở subdomain/ghép từ quá nhiễu -> chỉ giữ khi có thêm từ khóa phishing
    has_kw = al["fqdn"].str.replace("-", "", regex=False).map(lambda s: any(k in s for k in PHISH_KEYWORDS))
    if cfg.short_guard:
        short = np.array([brands[i].short for i in al["bi"]], dtype=bool) & al["reason"].isin(["subdomain", "token"]).to_numpy()
        al = al[~(short & ~has_kw.to_numpy())]
        has_kw = has_kw.loc[al.index]

    if cfg.use_context:
        tld = al["suffix"].str.split(".").str[-1]
        idn = al["is_idn"].astype(bool) & al["label"].map(is_mixed_or_confusable).astype(bool)
        al["score"] = (
            al["score"] + w["kw"] * has_kw + w["risky_tld"] * tld.isin(RISKY_SUFFIXES) + w["idn"] * idn
        ).clip(upper=1.0)
        al["reason"] = al["reason"] + np.where(has_kw, "+kw", "") + np.where(tld.isin(RISKY_SUFFIXES), "+tld", "") + np.where(idn, "+idn", "")

    al["brand"] = [brands[i].name for i in al["bi"]]
    # mỗi fqdn giữ thương hiệu có điểm cao nhất
    al = al.sort_values(["score", "fqdn"], ascending=[False, True]).drop_duplicates("fqdn")
    return al[["fqdn", "brand", "score", "reason"]].reset_index(drop=True)


def group_alerts(alerts: pd.DataFrame, names: pd.DataFrame) -> pd.DataFrame:
    """Gom cảnh báo theo tên miền đăng ký (eTLD+1) – đơn vị mà người duyệt xử lý.

    Điểm của nhóm = điểm fqdn cao nhất; giữ fqdn tiêu biểu, số fqdn và thời điểm CT sớm nhất.
    """
    cols = ["registered_domain", "brand", "score", "reason", "example_fqdn", "n_fqdn", "first_ct_ms"]
    if alerts.empty:
        return pd.DataFrame(columns=cols)
    a = alerts.merge(names[["fqdn", "registered_domain", "first_ct_ms"]], on="fqdn")
    a = a.sort_values(["score", "fqdn"], ascending=[False, True])
    g = a.groupby("registered_domain", sort=False).agg(
        brand=("brand", "first"), score=("score", "first"), reason=("reason", "first"),
        example_fqdn=("fqdn", "first"), n_fqdn=("fqdn", "size"), first_ct_ms=("first_ct_ms", "min"),
    )
    return g.reset_index().sort_values(["score", "registered_domain"], ascending=[False, True])[cols].reset_index(drop=True)
