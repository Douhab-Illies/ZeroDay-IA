# Historique des versions

## 1.1.0

- Test inter-réseaux sur CSE-CIC-IDS2018 : modèle entraîné sur CIC-IDS2017, testé sur 2018 sans
  aucune attaque étiquetée de 2018, avec trois scénarios (sans adaptation, seuil recalibré,
  autoencodeur réentraîné sur le trafic normal de 2018).
- Chargement de CSE-CIC-IDS2018 au format de 2017 : version par type d'attaque
  (`zeroday-ai preprocess --cic2018`) et journée du 20/02/2018 avec IP, pour les features de contexte
  (`--cic2018 --context`).
- `zeroday-ai cross-dataset` : options `--with-ips`, `--context`, `--exclude FAMILLE` (test à la fois
  zero-day et inter-réseaux) et `--replot`.
- Documentation : sections 6 et 6 bis de `docs/resultats.md`, résumé des résultats dans le README.

## 1.0.0

- ZeroDay-AI : autoencodeur et gradient boosting, calibration en surprise, fusion par somme, seuil à
  1 % de faux positifs.
- Features de contexte sur des fenêtres de 1 et 5 minutes.
- Évaluation leave-one-family-out sur CIC-IDS2017, baselines Isolation Forest et autoencodeur.
- Package installable, commande `zeroday-ai`, tests, intégration continue, licence MIT.
