import numpy as np
import pandas as pd
import pytest

from zeroday_ai.cic2018 import COLUMN_MAP, FEATURES, LABEL_MAP, build_2018
from zeroday_ai.preprocess import FAMILY


def test_column_map_is_one_to_one():
    assert len(set(COLUMN_MAP.values())) == len(COLUMN_MAP)


def test_families_match_2017():
    assert {fam for _, fam in LABEL_MAP.values()} <= set(FAMILY.values())
    assert LABEL_MAP["Benign"] == ("BENIGN", "BENIGN")


@pytest.fixture
def raw_2018_dir(tmp_path):
    r = np.random.default_rng(0)

    def flows(n, label):
        df = pd.DataFrame(r.uniform(0, 1000, (n, len(COLUMN_MAP))), columns=list(COLUMN_MAP))
        df.insert(1, "Protocol", 6)
        df["Label"] = label
        return df

    a = pd.concat([flows(30, "Benign"), flows(10, "DDOS attack-HOIC")], ignore_index=True)
    a.loc[0, "Flow Byts/s"] = np.inf                   # ligne à supprimer
    a.loc[1, "Flow Duration"] = -3                     # -> 0
    a.loc[2, "Init Fwd Win Byts"] = -1                 # conservé
    b = pd.concat([a.iloc[5:15], flows(5, "FTP-BruteForce")], ignore_index=True)   # bénin partagé entre fichiers
    a.to_csv(tmp_path / "DDOS attack-HOIC.csv", index=False)
    b.to_csv(tmp_path / "FTP-BruteForce.csv", index=False)
    return tmp_path


def test_build_2018(raw_2018_dir, tmp_path):
    df = build_2018(raw_2018_dir, tmp_path / "out.parquet")
    assert list(df.columns[: len(FEATURES)]) == FEATURES      # noms au format 2017, sans « Protocol »
    assert len(df) == 40 - 1 + 5                              # Inf supprimé, doublons entre fichiers retirés
    assert (df["Flow Duration"] >= 0).all()
    assert (df["Init_Win_bytes_forward"] == -1).any()
    assert set(df.Label) == {"BENIGN", "DDoS HOIC", "FTP-Patator"}
    assert set(df.Family) == {"BENIGN", "DDoS", "BruteForce"}
    pd.testing.assert_frame_equal(pd.read_parquet(tmp_path / "out.parquet"), df)


def test_build_2018_rejects_unknown_label(raw_2018_dir, tmp_path):
    f = raw_2018_dir / "FTP-BruteForce.csv"
    f.write_text(f.read_text().replace("FTP-BruteForce", "Alien"))
    with pytest.raises(SystemExit, match="labels inconnus"):
        build_2018(raw_2018_dir, tmp_path / "out.parquet")
