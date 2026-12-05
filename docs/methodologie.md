# Méthodologie

## 1. Le problème

Un zero-day est une attaque qu'on n'a jamais vue. Il n'existe donc aucun exemple étiqueté pour
apprendre à la reconnaître. ZeroDay-AI combine deux idées :

1. **Apprendre le normal** : deux autoencodeurs entraînés uniquement sur du trafic bénin signalent
   tout ce qui s'en écarte, quelle que soit l'attaque. L'un regarde chaque connexion, l'autre le
   comportement de la machine autour.
2. **Généraliser à partir des attaques connues** : un classifieur entraîné sur les attaques déjà
   observées reconnaît les comportements malveillants qu'elles partagent avec les nouvelles (volume
   anormal, balayage de ports, etc.).

Le modèle est évalué sur sa capacité à détecter des **familles d'attaques entières absentes de
l'entraînement** (voir section 6).

## 2. Données : CIC-IDS2017

Le dataset [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) (Canadian Institute for
Cybersecurity) couvre 5 jours de trafic d'un réseau d'entreprise simulé, avec 14 types d'attaques
regroupés ici en 8 familles. Les flux sont extraits par CICFlowMeter.

Les CSV doivent être placés dans `CSV/`, qui n'est pas versionné :

| Dossier | Contenu | Utilisé par |
|---|---|---|
| `CSV/MachineLearningCVE/` | 78 features par flux et le label | les baselines |
| `CSV/TrafficLabelling /` | les mêmes features, plus Flow ID, IP, ports, protocole et timestamp | ZeroDay-AI (features de contexte) |
| `CSV/CSE-CIC-IDS2018/` | CSE-CIC-IDS2018, un CSV par type d'attaque, sans IP ni timestamp | test inter-réseaux, features par flux |
| `CSV/CSE-CIC-IDS2018-officiel/` | CSE-CIC-IDS2018, un CSV par jour ; IP seulement le 20/02/2018 | test inter-réseaux avec contexte |
| `CSV/capture20110815-3.truncated.pcap.bz2` | CTU-13, scénario 13 : capture complète d'un réseau universitaire, botnet Virut | test sur un vrai botnet |

Le nom `TrafficLabelling ` se termine par un espace dans l'archive d'origine. Le code en tient compte.

**Test sur un autre réseau** : [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html), placé
dans `CSV/CSE-CIC-IDS2018/` (version organisée par type d'attaque, un CSV par attaque). Cette version n'a
ni IP ni timestamp, donc seules les features par flux sont utilisables. `src/zeroday_ai/cic2018.py`
renomme ses colonnes (noms abrégés de CICFlowMeter, par exemple `Tot Fwd Pkts`) au format de 2017 et
applique le même nettoyage. Pour le modèle avec contexte, la version officielle (un CSV par jour,
`CSV/CSE-CIC-IDS2018-officiel/`) est utilisée : seule sa journée du 20/02/2018 a les IP. L'heure y est
aussi notée sur 12 h sans AM/PM et reçoit la même correction.

Répartition après nettoyage (dataset avec contexte, 2 717 797 flux) :

| Famille | Types d'attaques | Flux |
|---|---|---|
| BENIGN | — | 2 254 286 |
| DoS | Hulk, GoldenEye, slowloris, Slowhttptest | 199 409 |
| DDoS | LOIC | 128 023 |
| PortScan | — | 119 922 |
| BruteForce | FTP-Patator, SSH-Patator | 11 976 |
| WebAttack | Brute Force, XSS, SQL Injection | 2 180 |
| Bot | Ares | 1 954 |
| Infiltration | — | 36 |
| Heartbleed | — | 11 |

## 3. Nettoyage (`src/zeroday_ai/preprocess.py`)

Ce dataset a des défauts connus, tous corrigés :

| Problème | Traitement |
|---|---|
| Noms de colonnes précédés d'espaces | `strip()` |
| `Fwd Header Length` présent deux fois (pandas renomme la copie en `.1`) | copie supprimée |
| Tiret mal encodé dans les labels `Web Attack � …` | labels normalisés |
| 288 602 lignes vides dans le CSV du jeudi matin (TrafficLabelling) | supprimées |
| 2 867 lignes avec `Inf` ou `NaN` (`Flow Bytes/s`, `Flow Packets/s`) | supprimées |
| 2 925 lignes avec des valeurs négatives impossibles (débordements de CICFlowMeter) | ramenées à 0. Seul le `-1` de `Init_Win_bytes_*`, qui veut dire « non disponible », est conservé. |
| 110 079 doublons exacts (dataset avec contexte) | supprimés |
| 8 colonnes constantes | supprimées |
| Heure notée sur 12 h sans AM/PM (« 1:30 » = 13 h 30) | +12 h aux heures inférieures à 8 h (heures de bureau) |

## 4. Features

**Features par flux (68)** : durées, tailles et nombre de paquets, débits, temps entre paquets
(IAT), flags TCP, fenêtres TCP, etc.

**Port de destination** : le numéro de port n'est pas une quantité (443 n'est pas « plus » que 80).
Il peut être remplacé par 10 catégories (http, https, ssh, ftp…). **Le modèle final ne l'utilise
pas** : ces catégories aidaient surtout par des raccourcis propres à ce dataset (voir
[résultats](resultats.md#effet-des-ports)).

**Features de contexte (19, `src/zeroday_ai/context.py`)** : un flux de scan ou de bot paraît banal tout seul.
Ce qui le trahit, c'est le comportement de la machine autour. Pour des fenêtres de 1 et 5 minutes :

| Feature | Ce qu'elle mesure | Attaque visée |
|---|---|---|
| `ctx_src_flows` | flux émis par la source | volume (DoS) |
| `ctx_src_dports` | ports distincts contactés par la source | scan de ports |
| `ctx_src_dsts` | hôtes distincts contactés par la source | balayage réseau |
| `ctx_dst_flows` | flux reçus par la destination | DoS / DDoS |
| `ctx_dst_srcs` | sources distinctes visant la destination | DDoS distribué |
| `ctx_pair_flows` | flux entre la paire source → destination | brute force |
| `ctx_pair_dports` | ports distincts de la paire | scan d'un hôte |

Cinq features de plus visent les attaques discrètes, qui ne font pas de volume :

| Feature | Ce qu'elle mesure | Attaque visée |
|---|---|---|
| `ctx_pair_flows_60m` | flux de la paire sur 1 h | persistance |
| `ctx_pair_minutes_60m` | minutes où la paire est active, sur 1 h | persistance |
| `ctx_pair_regularity_60m` | 1 / (1 + coefficient de variation des écarts entre minutes actives) | balise de bot |
| `ctx_new_pair` | première connexion de la source vers cette destination | machine compromise |
| `ctx_src_new_dsts_60m` | destinations contactées pour la première fois par la source, sur 1 h | machine compromise |

Le bot Ares de 2017 contacte son serveur toutes les 1 à 2 minutes pendant plus de 2 heures, avec
environ 4 connexions par minute active, contre 17 en médiane pour les paires normales. Les timestamps
de CIC-IDS2017 étant à la minute, la régularité se mesure entre minutes actives. Les features de
nouveauté ne sont calculées qu'après 1 h d'historique (0 avant) : sinon tout le début d'une capture
paraîtrait nouveau.

Les IP elles-mêmes ne sont jamais données au modèle : elles sont propres au réseau du dataset.

**Transformation** : log signé (`sign(x)·log(1+|x|)`, car les distributions ont des queues très
lourdes), puis standardisation apprise sur le bénin d'entraînement, puis écrêtage à ±10.

## 5. Modèle ZeroDay-AI (`src/zeroday_ai/detector/model.py`)

| Composant | Entraîné sur | Rôle | Dans le modèle final |
|---|---|---|---|
| Autoencodeur (87 → 128 → 64 → 16 → 64 → 128 → 87) | bénin seul | erreur de reconstruction = écart au normal | oui |
| Autoencodeur de comportement (19 → 128 → 64 → 16 → 64 → 128 → 19) | bénin seul, features de contexte seules | écart au comportement normal | oui |
| Gradient boosting (HistGradientBoosting, classes équilibrées) | bénin + attaques connues | probabilité d'attaque | oui |
| Deep SAD ([Ruff et al., ICLR 2020](https://arxiv.org/abs/1906.02694)) | bénin + attaques connues | distance au centre d'une hypersphère | évalué, non retenu |

**Pourquoi un second autoencodeur** : dans l'autoencodeur principal, un écart sur quelques features
de contexte se noie dans l'erreur de reconstruction des 68 features par flux. Le bot Ares en est
l'exemple : ses features de persistance sont nettement anormales, mais ses connexions, prises une par
une, sont banales. Avec un autoencodeur dédié au comportement, Bot passe de 8 % à 27 % de détection
zero-day ; avec les seules 14 features de contexte d'origine, il plafonne à 21 %.

Les attaques connues sont limitées à 20 000 exemples par type, pour que DoS Hulk n'écrase pas les
attaques rares.

**Calibration et fusion** : chaque score brut est converti en *surprise* =
`-log10(proportion de flux bénins au moins aussi anormaux)`, calculée sur la moitié A du bénin de
validation. Les surprises des composants sont **additionnées** (méthode de Fisher), ce qui cumule des
signaux faibles concordants. Une fusion par maximum a aussi été testée.

**Seuil** : quantile 99 % du score fusionné sur la moitié B du bénin de validation, soit un taux de
faux positifs cible de 1 %. Aucune information sur les attaques n'est utilisée pour le fixer.

## 6. Protocole d'évaluation

**Découpage** : le bénin est réparti au hasard en 60 % entraînement, 20 % validation et 20 % test.
Les attaques sont réparties de la même façon, et seul leur « entraînement » peut servir d'exemples
connus.

**Leave-one-family-out (`src/zeroday_ai/detector/lofo.py`)** : pour chacune des 8 familles F,

1. le modèle est entraîné sur le bénin et les **7 autres familles**, sans aucun exemple de F ;
2. le seuil est fixé sur du bénin ;
3. on mesure la part des flux de F détectés (taux de détection), le taux de faux positifs sur le
   bénin de test et la ROC-AUC.

C'est la simulation d'une attaque jamais vue. On rapporte la **moyenne par famille**, où chaque
famille compte autant, et le **total pondéré par le nombre de flux**, dominé par DoS, DDoS et PortScan.

**Modèle final (`src/zeroday_ai/detector/train.py`)** : entraîné avec toutes les familles. Son évaluation sur
le test mesure la détection d'**attaques connues** (flux jamais vus, mais de familles connues), pas
la détection zero-day.

**Test inter-réseaux (`src/zeroday_ai/detector/cross_dataset.py`)** : modèle à features par flux
entraîné sur CIC-IDS2017 avec toutes les familles, puis testé sur CSE-CIC-IDS2018. Trois scénarios, du
plus strict au plus réaliste : sans adaptation ; seuil recalibré sur du bénin 2018 ; autoencodeur
réentraîné sur du bénin 2018. Aucun n'utilise d'attaque étiquetée de 2018. Le bénin 2018 est réparti en
trois lots disjoints d'un million de flux (entraînement de l'autoencodeur, recalibration, test).
Avec `--with-ips` et `--context`, le test porte sur la journée du 20/02/2018 et le modèle avec contexte ;
`--exclude DDoS` retire en plus le DDoS de l'entraînement, pour un test à la fois zero-day et
inter-réseaux.

**Captures brutes (pcap)** : `src/zeroday_ai/pcap/flows.py` recalcule les flux d'un pcap avec les
définitions de CICFlowMeter-V3, y compris ses bugs (voir [docs/demo.md](demo.md)). Il a servi à tester
HOIC avec contexte à partir des captures brutes de CSE-CIC-IDS2018 ; les flux d'attaque y sont
identifiés par l'IP des machines attaquantes. `zeroday-ai train --exclude DDoS` produit le modèle sans
DDoS utilisé pour ce test.

**Test sur un vrai botnet** (`src/zeroday_ai/detector/ctu13.py`) : fenêtre de 3 h de la capture
complète du scénario 13 de CTU-13, flux recalculés par l'extracteur pcap. Étiquettes d'après la
documentation de CTU-13 : connexions de la machine infectée (botnet), des 6 machines normales
vérifiées (normal), le reste (fond, non étiqueté). Modèle entraîné sans aucun bot
(`zeroday-ai train --no-ports --exclude Bot`). Le trafic hors botnet est découpé en trois lots
disjoints (adaptation des autoencodeurs, recalibration, test), comme pour 2018 ; le serveur DNS du
réseau en fait partie, comme dans un trafic enregistré en conditions réelles. En plus des métriques
par connexion, chaque machine locale (au moins 100 connexions émises) est classée par part de ses
connexions en alerte : c'est l'ordre dans lequel un analyste les examinerait.

**Baselines** : un Isolation Forest et un autoencodeur seul, entraînés sur le bénin et sur les
features par flux (`CSV/MachineLearningCVE`). Comme ils ne voient aucune attaque, toutes les attaques
sont pour eux des zero-days.

## 7. Biais et limites connus

- **Sélection sur le test** : la fusion retenue (AE + comportement + GBM, somme) et les features de
  persistance ont été choisies en regardant les résultats du leave-one-family-out, Bot en particulier,
  ce qui rend ces chiffres légèrement optimistes.
- **Découpage aléatoire** : le bénin d'entraînement et de test vient des mêmes jours. Un découpage par
  jour serait plus strict.
- **Fenêtres complètes** : les features de contexte comptent toute la minute, y compris les flux qui
  suivent. En temps réel, il faudrait attendre la fin de la fenêtre, soit jusqu'à une minute de délai.
- **Familles minuscules** : Infiltration (36 flux) et Heartbleed (11 flux) donnent des pourcentages
  peu fiables.
- **Variabilité d'un entraînement à l'autre** : une seule exécution par configuration. Les variantes
  sans contexte ont varié de 2 à 5 points de moyenne par famille entre deux exécutions ; seuls des
  écarts plus grands sont à interpréter.
- **Changement de réseau** : le test sur CSE-CIC-IDS2018 montre que le modèle doit au minimum
  réapprendre le trafic normal du nouveau réseau, ou au moins recalibrer son seuil. Le modèle avec
  contexte n'a pu être testé que sur une journée et une attaque de 2018 (la seule avec les IP), et sur
  une fenêtre de 3 h d'un botnet de CTU-13. L'adaptation suppose un trafic de référence sans infection.
- **Conflits dans les données** : quelques centaines de flux d'attaque ont exactement les mêmes
  features qu'un flux bénin. Aucun modèle ne peut les distinguer.
