"""Unit/negative test cho chuẩn hóa, skeleton và bộ phát hiện."""

import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ctwatch.detect import baseline, ctwatch, group_alerts, load_brands  # noqa: E402
from ctwatch.normalize import normalize_name  # noqa: E402
from ctwatch.skeleton import skeleton  # noqa: E402
from ctwatch.synth import ATTACK_TYPES, generate  # noqa: E402

BRANDS = load_brands(ROOT / "configs/brands.json")


def names_of(*fqdns: str) -> pd.DataFrame:
    rows = [normalize_name(f) for f in fqdns]
    df = pd.DataFrame([r for r in rows if r])
    return df.assign(first_ct_ms=0)


def flagged(df_alerts: pd.DataFrame) -> set[str]:
    return set(df_alerts["fqdn"])


def test_normalize_wildcard_punycode_private_suffix():
    n = normalize_name("*.XN--VETCOMBANK-X2I.com.")
    assert n["wildcard"] and n["registered_domain"] == "xn--vetcombank-x2i.com"
    assert n["label"] == "vіetcombank"  # chữ і Cyrillic
    assert normalize_name("google-login.pages.dev")["registered_domain"] == "google-login.pages.dev"
    assert normalize_name("192.168.1.1") is None and normalize_name("localhost") is None


def test_skeleton_folds_homoglyph_visual_and_diacritic():
    assert skeleton("vіetcombank") == skeleton("vietcombank")       # Cyrillic і
    assert skeleton("vietcornbank") == skeleton("vietcombank")      # rn -> m
    assert skeleton("vietcombạnk") == skeleton("vietcombank")       # dấu tiếng Việt
    assert skeleton("paypa1") == skeleton("paypal")                 # 1 -> l


def test_ctwatch_detects_each_attack_family():
    attacks = [
        "vietcornbank.com", "xn--vetcombank-x2i.com", "vietcombank-xacthuc.top",
        "vietcombank.com.vn.secure-login.xyz", "vietcombank.top", "vietcombnak.net",
    ]
    hit = flagged(ctwatch(names_of(*attacks), BRANDS))
    assert hit == set(attacks)


def test_legit_domains_are_not_flagged():
    legit = ["www.vietcombank.com.vn", "portal.vietinbank.vn", "accounts.google.com", "mail.google.de", "momo.vn"]
    assert ctwatch(names_of(*legit), BRANDS).empty
    assert baseline(names_of(*legit), BRANDS).empty


def test_short_brand_guard_blocks_hex_noise():
    noisy = ["8048b4b0acb93ec8fd737dbe.netcraze.io", "vim.com", "acc.careers"]
    assert ctwatch(names_of(*noisy), BRANDS).empty
    # nhưng thương hiệu ngắn + từ khóa phishing vẫn bị bắt
    assert flagged(ctwatch(names_of("acb-xacthuc.online"), BRANDS)) == {"acb-xacthuc.online"}


def test_baseline_misses_combosquat_and_homograph():
    hit = flagged(baseline(names_of("vietcombank-xacthuc.top", "xn--vetcombank-x2i.com"), BRANDS))
    assert hit == set()


def test_group_alerts_one_row_per_registered_domain():
    n = names_of("a.facebook-login.ph", "b.facebook-login.ph", "c.facebook-login.ph")
    g = group_alerts(ctwatch(n, BRANDS), n)
    assert len(g) == 1 and g.loc[0, "n_fqdn"] == 3


def test_synthetic_generator_is_deterministic_and_never_legit():
    a, b = generate(BRANDS, 7, set()), generate(BRANDS, 7, set())
    pd.testing.assert_frame_equal(a, b)
    assert set(a["attack"]) == set(ATTACK_TYPES)
    for br in BRANDS:
        sub = a[a["brand_true"] == br.name]
        assert not any(br.is_legit(r, l) for r, l in zip(sub["registered_domain"], sub["label_ascii"]))
