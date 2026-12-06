"""Point d'entrée de la commande `zeroday-ai`.

Chaque sous-commande délègue au `main()` du module correspondant, qui garde ses propres options :
`zeroday-ai <commande> --help` les affiche.
"""
import importlib
import sys

from zeroday_ai import __version__

COMMANDS = {
    "preprocess": ("zeroday_ai.preprocess", "nettoie les CSV de CIC-IDS2017 (--context : features de contexte)"),
    "baseline-iforest": ("zeroday_ai.baselines.isolation_forest", "baseline Isolation Forest"),
    "baseline-ae": ("zeroday_ai.baselines.autoencoder", "baseline autoencodeur"),
    "lofo": ("zeroday_ai.detector.lofo", "évaluation zero-day (leave-one-family-out)"),
    "train": ("zeroday_ai.detector.train", "entraîne et sauvegarde le modèle final"),
    "predict": ("zeroday_ai.detector.predict", "analyse un CSV de flux avec le modèle sauvegardé"),
    "cross-dataset": ("zeroday_ai.detector.cross_dataset", "entraîne sur CIC-IDS2017, teste sur CSE-CIC-IDS2018"),
    "ctu13": ("zeroday_ai.detector.ctu13", "teste sur un vrai botnet (CTU-13, scénario 13)"),
    "days": ("zeroday_ai.detector.days", "évaluation zero-day avec un jour entier mis de côté"),
    "flows": ("zeroday_ai.pcap.cli", "extrait les flux d'un fichier pcap (format CICFlowMeter)"),
    "demo": ("zeroday_ai.demo.launch", "démo web : analyse d'un fichier pcap dans le navigateur"),
}


def usage() -> str:
    lines = [f"ZeroDay-AI {__version__}", "", "Usage : zeroday-ai <commande> [options]", "", "Commandes :"]
    lines += [f"  {name:<18}{desc}" for name, (_, desc) in COMMANDS.items()]
    lines += ["", "Détail des options : zeroday-ai <commande> --help"]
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
        print(f"Commande inconnue : {argv[0]}\n\n{usage()}", file=sys.stderr)
        return 2
    module = importlib.import_module(COMMANDS[argv[0]][0])  # import tardif : --help reste instantané
    sys.argv = [f"zeroday-ai {argv[0]}", *argv[1:]]
    module.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
