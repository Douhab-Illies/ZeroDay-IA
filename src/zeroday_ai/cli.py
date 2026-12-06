"""Entry point of the `zeroday-ai` command.

Each subcommand delegates to the `main()` of its module, which keeps its own options:
`zeroday-ai <command> --help` lists them.
"""
import importlib
import sys

from zeroday_ai import __version__

COMMANDS = {
    "preprocess": ("zeroday_ai.preprocess", "cleans the CIC-IDS2017 CSVs (--context: context features)"),
    "baseline-iforest": ("zeroday_ai.baselines.isolation_forest", "Isolation Forest baseline"),
    "baseline-ae": ("zeroday_ai.baselines.autoencoder", "autoencoder baseline"),
    "lofo": ("zeroday_ai.detector.lofo", "zero-day evaluation (leave-one-family-out)"),
    "train": ("zeroday_ai.detector.train", "trains and saves the final model"),
    "predict": ("zeroday_ai.detector.predict", "scores a CSV of flows with the saved model"),
    "cross-dataset": ("zeroday_ai.detector.cross_dataset", "trains on CIC-IDS2017, tests on CSE-CIC-IDS2018"),
    "ctu13": ("zeroday_ai.detector.ctu13", "tests on real botnets (CTU-13, 13 scenarios)"),
    "days": ("zeroday_ai.detector.days", "zero-day evaluation with a whole day held out"),
    "flows": ("zeroday_ai.pcap.cli", "extracts the flows of a pcap file (CICFlowMeter format)"),
    "demo": ("zeroday_ai.demo.launch", "web demo: analyzes a pcap file in the browser"),
}


def usage() -> str:
    lines = [f"ZeroDay-AI {__version__}", "", "Usage: zeroday-ai <command> [options]", "", "Commands:"]
    lines += [f"  {name:<18}{desc}" for name, (_, desc) in COMMANDS.items()]
    lines += ["", "Options: zeroday-ai <command> --help"]
    return "\n".join(lines)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(usage())
        return 0
    if argv[0] in ("-V", "--version"):
        print(__version__)
        return 0
    if argv[0] not in COMMANDS:
        print(f"Unknown command: {argv[0]}\n\n{usage()}", file=sys.stderr)
        return 2
    module = importlib.import_module(COMMANDS[argv[0]][0])  # late import: --help stays instant
    sys.argv = [f"zeroday-ai {argv[0]}", *argv[1:]]
    module.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
