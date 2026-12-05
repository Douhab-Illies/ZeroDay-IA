# Historique des versions

## 1.4.0

- Test sur un vrai botnet jamais vu : CTU-13, scénario 13 (Virut), avec un modèle entraîné sans aucun
  bot (`zeroday-ai ctu13`, `make ctu13`). Autoencodeurs adaptés au réseau : 16,8 % des connexions du
  botnet et 84 % de son canal de commande détectés pour 0,5 % de fausses alertes, machine infectée
  classée 2ᵉ sur 90 (v1.2 : 0,8 %, 27ᵉ). Un trafic d'adaptation déjà contaminé par le bot annule la
  détection (0,3 %) : limite documentée.
- Classement des machines par part de connexions en alerte (métrique d'analyste).
- Découpage de captures pcapng (`trim_pcap`).

## 1.3.0

- Détection des attaques discrètes : 5 features de contexte de plus (persistance d'une paire sur 1 h,
  régularité de ses contacts, destinations nouvelles) et un second autoencodeur dédié aux features de
  comportement, ajouté à la fusion. Détection zero-day de Bot : 6,3 % -> 26,5 % ; moyenne par famille :
  86,9 % -> 89,4 % ; total : 99,6 % -> 99,7 %. HOIC (captures brutes de 2018) : 100 % même à 0,1 % de
  fausses alertes, porté par l'autoencodeur de comportement.
- Démo : nouvelle interface, claire et sobre (thème, typographie, filets plutôt que cartes, icônes
  Lucide, états vide, chargement et erreur), profil « communication de bot possible ».

## 1.2.0

- Démo web (`zeroday-ai demo`, Streamlit) : analyse d'un fichier pcap, incidents avec profil d'attaque
  probable, chronologie, explication de chaque alerte, réglage du seuil sur un trafic normal de
  référence, export CSV. Interface épurée (ni bouton « Deploy », ni liens vers des services externes,
  ni statistiques d'usage). Deux captures d'exemple tirées de CSE-CIC-IDS2018
  (`zeroday-ai demo --download-examples`, lecture du zip distant par requêtes HTTP Range).
- Extraction des flux d'un pcap avec les features de CICFlowMeter-V3, bugs compris (flags du premier
  paquet seulement et colonnes permutées, premier paquet compté deux fois, fenêtre TCP du dernier
  paquet retour…), validée à 99,6 % ou plus sur chaque feature contre les flux officiels de 2018
  (`zeroday-ai flows`).
- HOIC testé avec contexte depuis les captures brutes : 100 % de détection par un modèle entraîné sans
  DDoS (0 % sans contexte). `zeroday-ai train --exclude FAMILLE`.
- Le modèle sauvegarde les surprises du bénin de référence : seuil réglable à d'autres taux de fausses
  alertes (`threshold_for(..., target_fpr=)`, `expected_fpr`).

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
