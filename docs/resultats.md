# Résultats

Tous les chiffres viennent de `make all`. Les fichiers détaillés sont dans
`results/` (JSON, journaux, figures) et les figures clés dans [`figures/`](figures/). Le seuil d'alerte
vise **1 % de faux positifs**, fixé sur du bénin uniquement. Le taux mesuré sur le bénin de test
reste entre 0,97 % et 1,03 % dans toutes les configurations.

## En résumé

| Question | Réponse | Section |
|---|---|---|
| Détecte-t-il une famille d'attaques jamais vue, sur le réseau où il a appris ? | Oui : 99,6 % des flux, 86,9 % en moyenne par famille. Bot reste à 6 %. | 1 |
| Qu'apportent le contexte et les ports ? | Le contexte est décisif (PortScan, BruteForce). Les ports aidaient surtout par des raccourcis propres au dataset : le modèle final s'en passe. | 2 |
| Fonctionne-t-il sur un autre réseau (CSE-CIC-IDS2018) ? | Pas tel quel (36 à 61 % de fausses alertes). Après réapprentissage du trafic normal local : 66 % de détection, 88 % hors HOIC et Infiltration. | 6 |
| Le contexte aide-t-il sur un autre réseau ? | Oui : sur un DDoS jamais vu, 88 % sans contexte, 100 % avec. Mais une seule attaque, bruyante, a pu être testée. | 6 bis |
| Et HOIC, l'échec du modèle sans contexte ? | Flux recalculés depuis les captures brutes : détecté à 100 % avec contexte, par un modèle qui n'a jamais vu de DDoS (contre 0 % sans contexte). | 6 ter |

## 1. Détection zero-day du modèle final

Configuration retenue : contexte oui, ports non, fusion autoencodeur + gradient boosting par somme.
Pour chaque famille, le modèle est entraîné **sans aucun exemple de cette famille**.

![Détection zero-day](figures/zeroday_ai_lofo.png)

| Famille jamais vue | Type | Flux | Détectés | ROC-AUC |
|---|---|---|---|---|
| DoS | Hulk | 178 179 | 100 % | |
| | GoldenEye | 10 282 | 100 % | |
| | slowloris | 5 685 | 100 % | |
| | Slowhttptest | 5 263 | 100 % | 1,0000 |
| DDoS | LOIC | 128 023 | 100 % | 1,0000 |
| PortScan | — | 119 922 | 100 % | 0,9999 |
| BruteForce | FTP-Patator | 6 878 | 100 % | |
| | SSH-Patator | 5 098 | 100 % | 1,0000 |
| WebAttack | Brute Force | 1 507 | 99,9 % | |
| | XSS | 652 | 100 % | |
| | SQL Injection | 21 | 90,5 % | 0,9999 |
| Infiltration | — | 36 | 88,9 % | 0,9840 |
| Heartbleed | — | 11 | 100 % | 1,0000 |
| **Bot** | Ares | 1 954 | **6,3 %** | 0,8971 |
| **Moyenne par famille** | | | **86,9 %** | |
| **Total pondéré** | | 463 511 | **99,6 %** | |

## 2. Apport de chaque idée

Meilleure fusion (AE + GBM, somme) pour chaque variante de features, toutes évaluées sur les mêmes flux :

| Famille jamais vue | Sans contexte ni ports | Ports seuls | Contexte + ports | **Contexte sans ports (final)** |
|---|---|---|---|---|
| DoS | 90,5 % | 96,1 % | 100 % | **100 %** |
| DDoS | 85,3 % | 95,4 % | 100 % | **100 %** |
| PortScan | 24,6 % | 24,6 % | 98,6 % | **100 %** |
| Bot | 2,2 % | 20,7 % | 8,2 % | **6,3 %** |
| BruteForce | 22,5 % | 82,8 % | 100 % | **100 %** |
| WebAttack | 91,3 % | 95,9 % | 100 % | **99,8 %** |
| Infiltration | 69,4 % | 91,7 % | 97,2 % | **88,9 %** |
| Heartbleed | 100 % | 100 % | 100 % | **100 %** |
| **Moyenne par famille** | 60,7 % | 75,9 % | 88,0 % | **86,9 %** |
| **Total pondéré** | 69,9 % | 76,8 % | 99,3 % | **99,6 %** |

### Effet du contexte

C'est le facteur décisif : la moyenne par famille passe de 61 % à 87 %. PortScan passe de 25 % à
100 %, car une source de scan contacte en médiane 996 ports distincts par minute, contre 4 pour le
trafic normal. BruteForce passe de 23 % à 100 %.

### Effet des ports

Sans contexte, les catégories de port font gagner 15 points. Avec le contexte, elles n'apportent
presque plus rien (88,0 % contre 86,9 %), et l'écart se joue surtout sur Infiltration, soit 3 flux
sur 36. Un test dédié a montré qu'elles agissent en partie comme des raccourcis propres au dataset.
Avec le gradient boosting seul, sans contexte :

| Famille jamais vue | Avec ports | Sans ports |
|---|---|---|
| WebAttack | 95,8 % | 90,8 % |
| DoS | 94,8 % | 67,8 % |
| Bot | 31,9 % | 2,2 % |
| Faux positifs sur le trafic web bénin | 4,5 % | 2,2 % |

La détection des WebAttacks est donc bien apprise, mais celle des Bots tient au port visé. Le modèle
final s'en passe, ce qui devrait mieux généraliser à un autre réseau.

## 3. Choix de la fusion

Configuration finale (contexte, sans ports), moyenne par famille :

| AE seul | Deep SAD seul | GBM seul | AE+GBM max | **AE+GBM somme** | AE+DeepSAD somme | Tous max | Tous somme |
|---|---|---|---|---|---|---|---|
| 71,8 % | 62,5 % | 80,1 % | 86,0 % | **86,9 %** | 85,6 % | 85,9 % | 86,6 % |

- **Les composants se complètent.** L'autoencodeur seul rate les WebAttacks (4 %), qui ressemblent à
  du trafic web normal. Le GBM seul rate Infiltration (39 %). Ensemble, ils couvrent les deux.
- **La somme bat le maximum.** Avec le maximum, chaque composant doit tenir environ 0,5 % de faux
  positifs, ce qui coûte cher à l'autoencodeur.
- **Deep SAD n'apporte rien** une fois le GBM présent, et il a été retiré de la fusion finale.

## 4. Attaques connues (modèle final)

Modèle entraîné avec toutes les familles et testé sur des flux jamais vus de ces familles :

| | Prédit normal | Prédit alerte |
|---|---|---|
| **Réel bénin** | 446 830 | 4 498 (1,0 %) |
| **Réel attaque** | 1 | 92 876 (100 %) |

Précision des alertes : 95,4 %. ROC-AUC : 1,0000.

![Matrice de confusion](figures/zeroday_ai_confusion.png)

## 5. Baselines (features par flux, bénin seul)

| Modèle | ROC-AUC | Détection à 1 % de FP | Précision des alertes |
|---|---|---|---|
| Isolation Forest | 0,903 | 1,2 % | 53,9 % |
| Autoencodeur | 0,977 | 56,3 % | 98,3 % |
| **ZeroDay-AI** (zero-day, total pondéré) | — | **99,6 %** | — |

Les baselines ne voient aucune attaque à l'entraînement. Leur détection est donc directement
comparable au total zero-day de ZeroDay-AI, même si elles utilisent l'autre version du dataset
(MachineLearningCVE, sans contexte).

## 6. Test sur un autre réseau : CSE-CIC-IDS2018

Le modèle est entraîné sur CIC-IDS2017 et testé sur [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html),
capturé un an plus tard sur un autre réseau (infrastructure AWS, autres machines), soit 3,7 millions de
flux bénins et 1,35 million d'attaques après nettoyage.

**Limite** : cette version de 2018 (un CSV par type d'attaque) n'a ni IP ni timestamp. Les features
de contexte sont donc impossibles à calculer, et ce premier test porte sur **le modèle à features par
flux** (autoencodeur et gradient boosting, sans contexte). Le modèle final, avec contexte, est testé
dans la [section 6 bis](#6-bis-le-modèle-avec-contexte-sur-la-journée-du-20022018) sur la seule
journée de 2018 qui garde les IP.

Trois scénarios, aucun n'utilisant d'attaque étiquetée de 2018 :

| Scénario | Ce qui vient de 2018 | Faux positifs | Détection (avec / sans ports) |
|---|---|---|---|
| Sans adaptation | rien | **36 à 61 %** ⚠ | inutilisable |
| Seuil recalibré | seuil réglé sur du bénin 2018 | 1 % | 34 % / 25 % |
| **AE adapté** | seuil + autoencodeur réentraîné sur du bénin 2018 | 1 % | **71 % / 66 %** |

![Test inter-réseaux](figures/cross_dataset_sans_ports.png)

### Ce que montre ce test

- **Le modèle de 2017 ne se transpose pas tel quel.** Le trafic normal de 2018 ne ressemble pas à
  celui de 2017 : l'autoencodeur en juge 51 à 66 % anormal. Les 99,6 % mesurés sur 2017 sont propres
  à ce réseau.
- **Recalibrer le seuil ne suffit pas.** Le taux de faux positifs revient à 1 %, mais l'autoencodeur
  de 2017 ne distingue plus les attaques (moins de 1 % de détection).
- **Réentraîner l'autoencodeur sur le trafic normal du nouveau réseau fonctionne.** C'est
  réaliste : il suffit d'enregistrer quelques jours de trafic, sans rien étiqueter. Le gradient boosting
  de 2017, lui, se transpose correctement sur plusieurs familles.

### Détail, scénario « AE adapté » (AE + GBM, somme, 1 % de faux positifs)

| Famille | Type | Flux | Sans ports | Avec ports | ROC-AUC (sans ports) |
|---|---|---|---|---|---|
| DDoS | LOIC-HTTP | 575 012 | 91,7 % | 93,9 % | |
| | **HOIC** (outil absent de 2017) | 198 861 | **0 %** | **0 %** | |
| | LOIC-UDP (absent de 2017) | 1 730 | 100 % | 100 % | 0,943 |
| DoS | Hulk | 145 199 | 92,4 % | 91,6 % | |
| | GoldenEye | 41 392 | 95,7 % | 85,8 % | |
| | slowloris | 9 711 | 99,5 % | 100 % | 0,996 |
| Bot | — | 144 535 | 58,0 % | 95,8 % | 0,987 |
| BruteForce | SSH-Patator | 94 048 | 100 % | 100 % | 0,998 |
| WebAttack | Brute Force, XSS, SQL Injection | 865 | 34,7 % | 37,0 % | 0,832 |
| Infiltration | — | 140 610 | **2,0 %** | **7,8 %** | **0,527** |
| **Moyenne par famille** | | | **59,4 %** | **66,9 %** | |
| **Total** | | 1 351 963 | **66,1 %** | **71,3 %** | |
| **Total sans HOIC ni Infiltration** | | | **88,0 %** | **94,1 %** | |

- **HOIC (0 %) est un vrai échec zero-day.** Cet outil de DDoS n'existe pas dans 2017, et ses flux,
  pris un par un, ressemblent à des requêtes HTTP normales. Les features de contexte (volume vers une
  même cible) seraient exactement ce qu'il faut, mais la journée de HOIC (21/02) n'a pas d'IP, même
  dans la version officielle.
- **Infiltration (ROC-AUC 0,53, soit le hasard)** : dans CSE-CIC-IDS2018, ces flux sont étiquetés
  d'après l'IP de la machine infectée sur la période de l'attaque. La plupart sont du trafic normal de
  cette machine, et aucun modèle ne peut les distinguer. C'est un défaut d'étiquetage connu du dataset.
- **Ports** : entre ces deux datasets, les catégories de port aident (Bot passe de 58 % à 96 %), car le
  bot utilise le même port dans les deux laboratoires du CIC. Ça ne prouve pas que ce raccourci tiendrait
  sur un réseau réel.

### Défauts de CSE-CIC-IDS2018 rencontrés

- **FTP-BruteForce et DoS-SlowHTTPTest sont inexploitables** : 193 360 et 139 890 flux, mais seulement
  54 et 55 flux uniques après suppression des doublons. Ces attaques ont échoué pendant la capture (le
  serveur refusait les connexions), comme l'ont montré Engelen et al. (2021). Elles sont exclues des
  totaux (moins de 100 flux).
- 2,4 millions de flux sont présents dans plusieurs fichiers, surtout du trafic bénin partagé entre
  les fichiers d'attaques. Ils sont dédupliqués.

## 6 bis. Le modèle avec contexte, sur la journée du 20/02/2018

Dans la version officielle de CSE-CIC-IDS2018 (« Processed Traffic Data for ML Algorithms », un CSV
par jour), **seule la journée du mardi 20/02/2018 garde les IP** ; les autres n'ont que le timestamp.
Cette journée permet donc de calculer les mêmes features de contexte qu'en 2017
(`zeroday-ai preprocess --cic2018 --context`). Elle contient 7,29 millions de flux bénins et une
attaque : **DDoS LOIC-HTTP** (576 168 flux), lancée par 10 machines contre un serveur web.

Pour que ce soit un vrai zero-day, le modèle est entraîné sur 2017 **sans aucun exemple de DDoS**
(`--exclude DDoS`). LOIC-HTTP est donc à la fois une famille jamais vue et un réseau jamais vu.
Configuration du modèle final : AE + GBM, somme, sans ports.

| Scénario (1 % de faux positifs) | Sans contexte | **Avec contexte** |
|---|---|---|
| Sans adaptation | 24 % de faux positifs ⚠ | 73 % de faux positifs ⚠ |
| Seuil recalibré sur du bénin 2018 | 50,2 % (AUC 0,942) | **99,9 %** (AUC 1,000) |
| AE réentraîné sur du bénin 2018 | 88,4 % (AUC 0,982) | **100,0 %** (AUC 1,000) |

Avec DDoS dans l'entraînement 2017, on obtient le même 99,9 % / 100 % avec contexte, contre
68,0 % / 93,1 % sans.

![Modèle avec contexte, LOIC-HTTP en zero-day sur 2018](figures/cross_dataset_20fev_contexte_zeroday.png)

**Ce que ça montre**

- **Le contexte est ce qui se transpose le mieux d'un réseau à l'autre.** Le gradient boosting avec
  contexte, qui n'a jamais vu de DDoS, détecte 99,9 % de LOIC-HTTP après une simple recalibration du
  seuil. Il a appris sur les DoS de 2017 qu'un volume anormal vers une même cible est suspect, et cette
  règle reste vraie sur un autre réseau. Les features par flux, elles, dépendent davantage du réseau.
- **L'attaque n'a pourtant pas la même forme qu'en 2017.** En 2017, le DDoS venait d'une seule
  adresse (6 435 flux par minute et par source, en médiane). En 2018, il est réparti sur 10 machines
  (924 flux par minute et par source), mais la victime reçoit 9 208 flux par minute, contre 34 en
  médiane pour le trafic normal. Les features par destination le trahissent.
- **Sans adaptation, le modèle reste inutilisable** (73 % de faux positifs) : le réseau de 2018 est
  beaucoup plus grand (31 000 adresses sources dans la journée), et les comptages de contexte du trafic
  normal y sont différents. Recalibrer le seuil sur du trafic normal local suffit à corriger.
- **L'autoencodeur de 2017 seul, recalibré, détecte 0 %** (AUC 0,53) : tout le trafic de 2018 lui
  paraît anormal, attaque ou non. Réentraîné sur le bénin de 2018, il monte à 100 %.

**Limites** : une seule attaque, et une attaque bruyante. LOIC-HTTP inonde un serveur : c'est le cas
le plus favorable pour des features de volume. Ce résultat ne dit rien des attaques discrètes (Bot,
Infiltration), ni de HOIC, dont la journée n'a pas d'IP. Pour HOIC, il faudrait extraire les flux des
captures brutes (.pcap) du 21/02/2018 avec CICFlowMeter.

## 6 ter. HOIC avec contexte, depuis les captures brutes

La journée de HOIC (21/02/2018) n'a pas d'IP dans les CSV de CSE-CIC-IDS2018. Mais les captures brutes
(pcap) du dataset sont publiques : celle du serveur visé (172.31.69.28, 2 Go, 2,17 millions de flux)
a été repassée dans l'extracteur de flux de ZeroDay-AI, qui reproduit CICFlowMeter (validé à 99,6 %
ou plus sur chaque feature, voir [docs/demo.md](demo.md#du-pcap-aux-flux--reproduire-cicflowmeter)).
Les flux HOIC sont identifiés par l'IP des 10 machines attaquantes.

Seuil réglé sur le trafic normal de 2018 (1 million de flux bénins du 20/02, avec contexte) :

| Modèle (contexte, sans ports) | Faux positifs mesurés | HOIC détecté | ROC-AUC |
|---|---|---|---|
| Final (toutes les familles de 2017) | 1,0 % | 99,9 % | 1,000 |
| **Entraîné sans aucun DDoS** | 1,0 % | **100 %** | 1,000 |
| Entraîné sans aucun DDoS, seuil à 0,1 % | 0,09 % | 99,9 % | |

Pour mémoire, sans contexte (section 6), HOIC était détecté à **0 %**.

- **Le contexte résout HOIC.** Prises une par une, ses connexions ressemblent à des requêtes web
  normales. Mais la cible reçoit de 37 000 à 48 000 connexions par minute, contre une valeur typique
  de 63 dans le trafic normal de 2017.
- **C'est une vraie détection zero-day sur un nouveau réseau** : le modèle sans DDoS n'a vu, en
  attaques volumétriques, que les DoS de 2017 (une seule source). Il ne connaît ni HOIC, ni le réseau
  de 2018 ; seul le seuil vient du trafic normal de 2018.
- **Réserve** : le contexte de HOIC est calculé sur la capture du serveur visé, celui du bénin de
  référence sur les flux de tout le réseau (CSV officiel). Les comptages vers la cible, qui portent la
  détection, sont les mêmes dans les deux cas ; les comptages par source peuvent être sous-estimés dans
  la capture.

Même démarche sur la force brute SSH du 14/02 (capture du serveur visé, 1 761 connexions d'attaque) :
99,9 % détectées au seuil de 2017.

## 7. Ce qui reste difficile

- **Bot dans 2017 (6 %)** : le bot Ares contacte son serveur de commande avec peu de connexions,
  espacées, sans signature de volume. Sa ROC-AUC de 0,90 montre que le signal existe, mais il n'est pas
  assez fort à 1 % de faux positifs. Piste : des features sur la régularité des connexions.
- **Changement de réseau** : sans adaptation, le modèle est inutilisable sur un nouveau réseau. Il faut
  au minimum réentraîner l'autoencodeur sur le trafic normal local. Piste : adapter aussi le gradient
  boosting (adaptation de domaine) et entraîner sur plusieurs réseaux à la fois.
- **Attaques volumétriques discrètes par flux** (HOIC) : résolues par les features de contexte (0 %
  sans, 100 % avec, sections 6 bis et 6 ter). Le contexte ne dit rien, en revanche, des attaques à
  faible volume (Bot, Infiltration).

Voir aussi les [biais connus](methodologie.md#7-biais-et-limites-connus).
