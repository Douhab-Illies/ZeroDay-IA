"""Synthetic data shared by the tests: no test needs the real dataset."""
import numpy as np
import pandas as pd
import pytest


@pytest.fixture
def rng():
    return np.random.default_rng(0)


@pytest.fixture
def raw_csv_dir(tmp_path):
    """A mini CSV in the MachineLearningCVE format, with all the flaws of the real dataset."""
    r = np.random.default_rng(1)
    n = 60
    rows = pd.DataFrame({
        " Destination Port": r.choice([80, 443, 22], n),
        " Flow Duration": r.integers(1, 10_000, n).astype(float),
        "Flow Bytes/s": r.uniform(0, 1e5, n),
        " Fwd Header Length": r.integers(20, 400, n),
        "Init_Win_bytes_forward": r.integers(0, 65_535, n),
        " Bwd PSH Flags": 0,                       # constant column
        " Label": "BENIGN",
    })
    rows.insert(4, " Fwd Header Length ", rows[" Fwd Header Length"])  # becomes ".1" after strip
    rows.loc[50:54, " Label"] = "DDoS"
    rows.loc[55:57, " Label"] = "Web Attack \x96 XSS"  # badly encoded dash, as in the dataset
    rows.loc[1, "Flow Bytes/s"] = np.inf               # row to drop
    rows.loc[2, " Flow Duration"] = -12                # valeur impossible -> 0
    rows.loc[3, "Init_Win_bytes_forward"] = -1         # "not available": kept
    rows.loc[59] = rows.loc[10]                        # doublon exact
    # pandas would rename two identical columns; the header is written by hand to reproduce the CSV
    header = ",".join(c.rstrip() if c.endswith("Length ") else c for c in rows.columns)
    path = tmp_path / "Monday-WorkingHours.pcap_ISCX.csv"
    with open(path, "w", encoding="latin-1") as f:
        f.write(header + "\n")
        rows.to_csv(f, header=False, index=False)
    return tmp_path
