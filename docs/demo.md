# Démo web : analyse d'un fichier pcap

`zeroday-ai demo` ouvre une application web dans le navigateur. On y charge une capture réseau
(`.pcap` ou `.pcapng`, enregistrée avec Wireshark ou tcpdump) et l'application affiche les attaques
qu'elle contient.

![Démo](figures/demo.png)

## Lancer la démo

```bash
make setup        # installe aussi les dépendances de la démo (Streamlit)
make demo-data    # une seule fois : deux captures d'exemple (~75 Mo, ~8 min)
make demo         # ouvre http://localhost:8501 (Ctrl+C pour l'arrêter)
```

Le modèle entraîné doit être présent dans `models/ZeroDay-AI/` (`make train`). Un lien direct ouvre
un exemple : `http://localhost:8501/?exemple=ddos_hoic_2018-02-21.pcap`.

| Exemple | Contenu | Résultat |
|---|---|---|
| `ddos_hoic_2018-02-21.pcap` (60 Mo) | serveur web, 3 min normales puis DDoS HOIC par 10 machines | 100 % des connexions d'attaque détectées, profil « DDoS » |
| `ssh_bruteforce_2018-02-14.pcap` (14 Mo) | serveur, 4 min normales puis force brute SSH | 99,7 % détectées, profil « Force brute SSH » |

Les exemples sont des extraits des captures brutes de CSE-CIC-IDS2018, en accès libre sur AWS.
`zeroday-ai demo --download-examples` lit le zip du jour à distance (requêtes HTTP Range) et ne
télécharge que le début de la capture, jusqu'à la fin de la fenêtre gardée (environ 1 min pour
l'exemple HOIC, 7 min pour l'exemple SSH, dont l'attaque se trouve plus loin dans la capture).

L'interface est volontairement sobre : thème clair, une seule couleur d'accent, filets de 1 px plutôt
que des cartes, chiffres alignés, icônes au trait (Lucide). `zeroday-ai demo` lance Streamlit sans
bouton « Deploy », sans options de développement, sans liens externes ni statistiques d'usage
envoyées. Le style est dans `src/zeroday_ai/demo/ui.py`.

## Ce que montre l'application

1. **Vue d'ensemble** : période, paquets, connexions, connexions en alerte, incidents.
2. **Attaques détectées** : une ligne par profil, avec les machines visées et la période.
3. **Chronologie** : connexions normales et en alerte, minute par minute (échelle logarithmique).
4. **Incidents** : une ligne par source qui vise une machine, avec le profil, la période, la part
   des connexions de cette paire en alerte et la raison.
5. **Détail d'un incident** : les caractéristiques qui s'écartent le plus du trafic normal,
   comparées à leur valeur habituelle, et la surprise de chaque composant du modèle.
6. **Export** des connexions notées en CSV.

Sans fichier, la page explique la démarche et propose les exemples. Pendant l'analyse, un squelette
de la page s'affiche ; un fichier illisible donne un message qui dit quoi vérifier.

**Le modèle ne nomme pas les attaques** : il signale des connexions anormales, ce qui lui permet de
détecter des attaques jamais vues. Le profil affiché (scan de ports, balayage du réseau, force brute,
DoS, DDoS, communication de bot possible, attaque web possible, anomalie) est déduit de règles simples
sur les features de contexte
(`src/zeroday_ai/demo/analysis.py`).

**Sensibilité** : taux de fausses alertes visé, 0,1 %, 1 % ou 5 %. Il est mesuré sur le trafic normal
de référence.

**Seuil adaptatif** (interrupteur dans la barre latérale) : le seuil est recalculé chaque minute à
partir des 3 heures précédentes de la capture, pour suivre l'évolution du trafic normal au fil de la
journée. Il faut au moins 30 minutes d'historique : sur une capture plus courte (comme les deux
exemples), le seuil reste fixe et la page le signale. Une attaque massive ne fait pas monter le seuil :
le quart des minutes les plus chargées en alertes est ignoré, et la hausse du seuil est limitée
(`src/zeroday_ai/detector/adaptive.py` ; mesures dans les
[résultats, section 1 ter](resultats.md#1-ter-un-jour-entier-mis-de-côté)).

**Adapter au réseau** : on peut charger une capture de trafic normal du réseau analysé. Le seuil est
alors réglé sur ce trafic, au lieu de celui de CIC-IDS2017. C'est ce que recommandent les tests
inter-réseaux ([résultats, section 6](resultats.md#6-test-sur-un-autre-réseau--cse-cic-ids2018)) : sans
ce réglage, une partie du trafic normal d'un autre réseau est signalée à tort.

## Du pcap aux flux : reproduire CICFlowMeter

Le modèle a été entraîné sur des flux calculés par **CICFlowMeter-V3**, l'outil Java du CIC. Pour que
les flux d'un pcap ressemblent à ceux de l'entraînement, `src/zeroday_ai/pcap/flows.py` reproduit ses
définitions, **y compris ses bugs** :

| Règle de CICFlowMeter-V3 | Conséquence |
|---|---|
| Un flux se termine au premier FIN (inclus) ou 120 s après son premier paquet | le ACK final ouvre un nouveau petit flux |
| Les flux d'un seul paquet ne sont pas exportés | |
| Le premier paquet compte deux fois dans les statistiques de taille du flux | `Packet Length Mean/Std/Variance`, `Average Packet Size` |
| Les « compteurs » de flags ne regardent que le premier paquet | valeurs 0 ou 1 |
| Les flags sont rangés dans une HashMap Java et écrits dans l'ordre de parcours de la table | la colonne `PSH Flag Count` contient le SYN, `SYN Flag Count` le PSH, `URG Flag Count` le FIN, etc. |
| `Init_Win_bytes_backward` est écrasé à chaque paquet retour | c'est la fenêtre du dernier paquet retour |
| Dans CIC-IDS2017 seulement, l'en-tête UDP reprend la longueur du dernier en-tête TCP lu | reproduit par défaut (`udp_header="cic2017"`) |

L'ordre des flags a été prédit à partir des codes de hachage Java des noms de flags (`"FIN"`,
`"SYN"`…) dans une table de 16 cases, puis confirmé sur les données.

**Validation** : les flux extraits des captures brutes de CSE-CIC-IDS2018 ont été comparés aux flux
officiels du dataset, calculés par CICFlowMeter sur les mêmes captures. Sur les 7 278 flux appariés
sans ambiguïté (même port, protocole, durée à la microseconde et nombres de paquets), **toutes les
features concordent pour au moins 99,6 % des flux**, la plupart pour 100 %. Avec les définitions
« naturelles » (flags comptés sur tout le flux, fenêtre du premier paquet retour), les flags et la
fenêtre TCP ne concordaient que pour 0 à 59 % des flux, et l'autoencodeur jugeait anormale toute
capture : sa surprise médiane sur une machine normale est passée de 4,6 à 2,7 après correction.

Vitesse : environ 35 000 flux par seconde (2,2 millions de flux, une capture de 2 Go, en 62 s sur
Apple M5).

La commande `zeroday-ai flows capture.pcap` exporte ces flux en CSV, au format de CIC-IDS2017.

## Limites

- **Changement de réseau** : sans trafic de référence, le seuil vient de CIC-IDS2017. Sur un autre
  réseau, attendez-vous à des fausses alertes.
- **Trafic d'internet non sollicité** : un serveur exposé reçoit des sondes en continu (SMB, Telnet,
  SSH…). CSE-CIC-IDS2018 les étiquette « normales », mais ce sont des scans, et le modèle les signale.
- **Point de vue de la capture** : les features de contexte ne comptent que les connexions présentes
  dans le fichier. Une capture prise sur une seule machine ne voit pas le reste du réseau.
- **Temps réel** : l'application analyse un fichier complet, pas un flux en direct. Le seuil adaptatif
  n'utilise pourtant que le passé de chaque minute : il fonctionnerait tel quel sur un flux en direct.
