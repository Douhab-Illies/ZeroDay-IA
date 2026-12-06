"""zeroday-ai flows capture.pcap: extracts the flows of a pcap in CICFlowMeter format (CSV)."""
import argparse
import time
from pathlib import Path

from zeroday_ai.pcap.flows import compute_features, read_packets


def main():
    p = argparse.ArgumentParser(description="Extracts the flows of a pcap, with the CICFlowMeter features.")
    p.add_argument("pcap")
    p.add_argument("--out", help="output CSV (default: next to the pcap, as _flows.csv)")
    args = p.parse_args()
    t0 = time.time()
    packets = read_packets(args.pcap)
    flows = compute_features(packets)
    out = Path(args.out or Path(args.pcap).with_name(Path(args.pcap).stem + "_flows.csv"))
    flows.to_csv(out, index=False)
    print(f"{len(packets):,} packets -> {len(flows):,} flows -> {out} ({time.time() - t0:.0f} s)")
    print(f"To score it: zeroday-ai predict {out} --no-hour-fix")


if __name__ == "__main__":
    main()
