# Résultats

Tous les chiffres viennent d'une même exécution de `make all`. Les fichiers détaillés sont dans
`results/` (JSON, journaux, figures) et les figures clés dans [`figures/`](figures/). Le seuil d'alerte
vise **1 % de faux positifs**, fixé sur du bénin uniquement. Le taux mesuré sur le bénin de test
reste entre 0,97 % et 1,03 % dans toutes les configurations.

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

## 6. Ce qui reste difficile

- **Bot (6 %)** : le bot Ares contacte son serveur de commande avec peu de connexions, espacées, sans
  signature de volume. Sa ROC-AUC de 0,90 montre que le signal existe, mais il n'est pas assez fort à
  1 % de faux positifs. Piste : des features sur la régularité des connexions (balisage périodique
  vers la même destination).
- **Généralisation** : tout est mesuré sur un seul réseau simulé. La prochaine validation serait
  d'entraîner sur CIC-IDS2017 et de tester sur CSE-CIC-IDS2018.

Voir aussi les [biais connus](methodologie.md#7-biais-et-limites-connus).
