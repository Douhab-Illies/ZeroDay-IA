# Historique des versions

## 1.7.0

- Seuil adaptatif testé sur les 13 scénarios de CTU-13 (deux scénarios d'adaptation de plus dans
  `zeroday-ai ctu13`). Seul, sur le modèle de 2017 : 2 % de fausses alertes après 30 minutes, comme une
  recalibration manuelle mais sans capture de référence, et aucune détection : il faut réapprendre le
  trafic normal. Avec les autoencodeurs adaptés : détection médiane 13,0 % au lieu de 9,6 %, fausses
  alertes 0,4 % au lieu de 0,3 %. Mesures après la mise en route ajoutées.
- Seuil adaptatif : le premier seuil calculé n'est plus limité en hausse (l'écart initial n'est pas
  une dérive). Découpage par jour : 1,4 % de fausses alertes en moyenne au lieu de 1,7 %, sans perte
  de détection.

## 1.6.0

- Seuil adaptatif (`detector/adaptive.py`) : recalculé chaque minute sur les 3 heures précédentes,
  sans étiquette. Le quart des minutes les plus chargées en alertes est ignoré (une attaque massive ne
  fait pas monter le seuil) et la hausse est limitée à 2 par heure (attaque longue en début de
  fenêtre). Sur le découpage par jour : 1,7 % de fausses alertes en moyenne au lieu de 2,8 %, aucune
  attaque perdue sauf Bot (38,9 % au lieu de 46,8 %, contre 20,4 % pour le meilleur seuil fixe au même
  taux). Un quantile glissant simple, lui, se fait piéger (DoS 6,6 %).
- `zeroday-ai days` compare seuil fixe et adaptatif ; `--save-scores` garde les surprises par
  connexion pour étudier d'autres règles sans réentraîner.
- Démo : interrupteur « Seuil adaptatif » (captures de plus de 30 minutes).
- La minute de chaque connexion est gardée comme métadonnée (`Minute`, jamais une feature) ; le jeu
  de données est par ailleurs identique.

## 1.5.0

- Variabilité mesurée : `zeroday-ai lofo --seeds 42 1 2 3 4` refait découpage et entraînement pour
  chaque graine. Modèle final : 89,0 % ± 1,2 de moyenne par famille, Bot 24 % ± 9 ; le composant de
  comportement améliore Bot à chaque graine (+8 à +18 points). Graine réglable dans `ZeroDayAI`.
- Découpage par jour : `zeroday-ai days` entraîne sur 4 jours et teste sur le cinquième. Familles du
  jour détectées (Bot 47 %), mais 2 à 5 % de fausses alertes au lieu de 1 % : le seuil doit être
  recalibré. Mise en évidence de scans de ports étiquetés BENIGN dans CIC-IDS2017 (15 % du bénin du
  jeudi), et fausses alertes données aussi hors de ce trafic.
- CTU-13 complet : `zeroday-ai ctu13 --scenario all` teste les 13 scénarios (7 botnets) avec les
  machines infectées de chaque README. Détection médiane 9,6 % (pondérée 27,3 %), de 0 à 92 % selon
  le botnet, fausses alertes ≤ 0,6 % ; v1.2 : médiane 3,0 %. Classement de plusieurs machines infectées.
- Captures `.bz2` lues sans décompression, connexions mises en cache en parquet, captures coupées au
  milieu d'un paquet acceptées ; un scénario en échec n'arrête plus les autres.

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
