import numpy as np
import pandas as pd
import pytest

from zeroday_ai.preprocess import FAMILY, build, clean_label, load_file


@pytest.mark.parametrize("raw, expected", [
    ("Web Attack \x96 Brute Force", "Web Attack - Brute Force"),
    ("Web Attack \x96 XSS", "Web Attack - XSS"),
    ("Web Attack \x96 Sql Injection", "Web Attack - Sql Injection"),
    (" BENIGN ", "BENIGN"),
    ("DDoS", "DDoS"),
])
def test_clean_label(raw, expected):
    assert clean_label(raw) == expected


def test_every_label_has_a_family():
    assert set(FAMILY.values()) == {"BENIGN", "DoS", "DDoS", "PortScan", "Bot", "BruteForce",
                                    "WebAttack", "Infiltration", "Heartbleed"}


def test_load_file_strips_and_drops_duplicate_column(raw_csv_dir):
    df = load_file(raw_csv_dir / "Monday-WorkingHours.pcap_ISCX.csv")
    assert "Fwd Header Length" in df.columns
    assert "Fwd Header Length.1" not in df.columns
    assert not any(c != c.strip() for c in df.columns)
    assert (df.Day == "Monday").all()
    assert "Web Attack - XSS" in set(df.Label)


@pytest.fixture
def built(raw_csv_dir, tmp_path):
    return build(raw_csv_dir, tmp_path / "out" / "clean.parquet")


def test_build_writes_parquet(built, tmp_path):
    on_disk = pd.read_parquet(tmp_path / "out" / "clean.parquet")
    pd.testing.assert_frame_equal(on_disk, built)


def test_build_cleans_values(built):
    feats = built.columns.difference(["Label", "Family", "Day", "split"])
    assert np.isfinite(built[feats].to_numpy()).all()
    assert len(built) == 60 - 1 - 1          # une ligne Inf, un doublon
    assert (built["Flow Duration"] >= 0).all()
    assert (built["Init_Win_bytes_forward"] == -1).any()   # le -1 légitime est conservé


def test_build_drops_constant_columns(built):
    assert "Bwd PSH Flags" not in built.columns


def test_build_families_and_splits(built):
    assert set(built.Family) == {"BENIGN", "DDoS", "WebAttack"}
    attacks = built[built.Label != "BENIGN"]
    assert (attacks.split == "test").all()     # aucune attaque à l'entraînement
    assert set(built[built.Label == "BENIGN"].split) == {"train", "val", "test"}


def test_build_rejects_unknown_label(raw_csv_dir, tmp_path):
    path = raw_csv_dir / "Monday-WorkingHours.pcap_ISCX.csv"
    path.write_text(path.read_text(encoding="latin-1").replace("DDoS", "Alien"), encoding="latin-1")
    with pytest.raises(SystemExit, match="Labels inconnus"):
        build(raw_csv_dir, tmp_path / "x.parquet")


def test_build_fails_without_csv(tmp_path):
    with pytest.raises(SystemExit, match="Aucun CSV"):
        build(tmp_path, tmp_path / "x.parquet")
