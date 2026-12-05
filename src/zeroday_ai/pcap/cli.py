"""zeroday-ai flows capture.pcap : extrait les flux d'un pcap au format CICFlowMeter (CSV)."""
import argparse
import time
from pathlib import Path

from zeroday_ai.pcap.flows import compute_features, read_packets


def main():
    p = argparse.ArgumentParser(description="Extrait les flux d'un pcap, avec les features de CICFlowMeter.")
    p.add_argument("pcap")
    p.add_argument("--out", help="CSV de sortie (par défaut : à côté du pcap, en _flows.csv)")
    args = p.parse_args()
    t0 = time.time()
    packets = read_packets(args.pcap)
    flows = compute_features(packets)
    out = Path(args.out or Path(args.pcap).with_name(Path(args.pcap).stem + "_flows.csv"))
    flows.to_csv(out, index=False)
    print(f"{len(packets):,} paquets -> {len(flows):,} flux -> {out} ({time.time() - t0:.0f} s)")
    print(f"Analyse : zeroday-ai predict {out} --no-hour-fix")


if __name__ == "__main__":
    main()
