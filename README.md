# 🕸️ IP-Intelligence

Enrichissement **100 % local** d'adresses IP : géolocalisation, ASN, registre (RIR/RIPE), contact *abuse*, listes noires, Tor/VPN/cloud, score de menace, export graphe et dashboard web.

Vous donnez un fichier texte avec une IP par ligne, l'outil interroge **vos bases téléchargées sur disque** et ne fait **aucune requête réseau** pendant l'analyse. Seul `fetch_dbs.py` accède à Internet, uniquement pour mettre à jour les bases.

```
ips.txt ──► ipintel.py ──► tableau coloré + ips.enriched.json / .csv / .jsonl
                │
                ├──► --graph  net.gexf     (Gephi, Cytoscape)
                └──► --webui               (dashboard Gradio sur 127.0.0.1)
```

---

## Sommaire

1. [Installation](#1-installation)
2. [Démarrage rapide](#2-démarrage-rapide)
3. [Préparer les bases de données](#3-préparer-les-bases-de-données)
4. [Référence de la ligne de commande](#4-référence-de-la-ligne-de-commande)
5. [Lire les résultats](#5-lire-les-résultats)
6. [Score de menace](#6-score-de-menace)
7. [Export graphe (Gephi)](#7-export-graphe-gephi)
8. [Dashboard web](#8-dashboard-web)
9. [Recettes](#9-recettes)
10. [Dépannage](#10-dépannage)

---

## 1. Installation

**Prérequis** : Python ≥ 3.9.

```bash
git clone https://github.com/November-Squad/IP-Intelligence.git
cd IP-Intelligence
```

Le cœur de l'outil n'a **aucune dépendance obligatoire**. Chaque extension s'active en installant son paquet :

| Fonctionnalité | Paquets | Sans le paquet |
|---|---|---|
| Affichage soigné (barres de progression, tableau coloré) | `rich` | repli en affichage ANSI simple |
| Lecture des bases `.mmdb` (MaxMind, DB-IP, IPinfo…) | `maxminddb` | les `.mmdb` sont ignorés (avertissement) |
| Export graphe `--graph` | `networkx` | option indisponible |
| Dashboard `--webui` | `gradio` (≥ 6), `plotly`, `pandas` | option indisponible |

```bash
pip install rich maxminddb                          # recommandé
pip install networkx gradio plotly pandas           # optionnel : graphe + dashboard
```

> ⚠️ Gardez les cinq fichiers `.py` **dans le même dossier** : `ipintel.py` importe `threat_scorer.py`, `graph_exporter.py` et `web_dashboard.py` s'ils sont présents. S'ils sont absents, la fonctionnalité correspondante est simplement désactivée.

---

## 2. Démarrage rapide

```bash
# 1. Télécharger les bases « légères » dans ./data
python fetch_dbs.py

# 2. Préparer la liste d'IP (une par ligne)
printf "8.8.8.8\n1.1.1.1\n185.220.101.1\n" > ips.txt

# 3. Analyser
python ipintel.py ips.txt
```

Résultat : un tableau dans le terminal et un fichier `ips.enriched.json` créé à côté de `ips.txt`.

Pour voir ce que l'outil a trouvé comme bases sur votre machine :

```bash
python ipintel.py --sources
```

### Format du fichier d'entrée

Une adresse par ligne. Sont acceptés :

| Écriture | Traitement |
|---|---|
| `8.8.8.8`, `2001:4860:4860::8888` | IPv4 / IPv6 |
| `1.2.3.4:443`, `[::1]:80` | le port est ignoré |
| `8[.]8[.]8[.]8` | adresse « défangée » (rapports de menace) |
| `::ffff:1.2.3.4` | converti en IPv4 |
| `# commentaire`, lignes vides | ignorés |

Les doublons sont supprimés et les lignes invalides sont signalées (les 5 premières sont détaillées). Les adresses sont **normalisées** dans les résultats (par exemple, un IPv6 est écrit sous sa forme compressée).

---

## 3. Préparer les bases de données

Toutes les sources sont **optionnelles** : l'outil utilise ce qu'il trouve et affiche `○ aucune donnée dans data/xxx/` pour le reste. Plus vous avez de sources, plus les résultats sont riches.

Par défaut les bases sont lues dans `./data`. Pour un autre emplacement : `--data DIR` ou la variable d'environnement `IPINTEL_DATA`.

```
data/
├── mmdb/         *.mmdb                       géoloc + ASN
├── asn/          ip2asn-combined.tsv(.gz)     plage → ASN, pays, nom
├── rir/          delegated-*-extended-latest  registre, pays, statut, date
├── rpsl/         ripe.db.*.gz / apnic.db.*.gz netname, organisation, abuse, routes
├── blocklists/   *.netset, *.txt…             listes noires
├── ranges/       *.json, *.txt                cloud, Tor, VPN, CDN
└── peeringdb/    net.json                     type d'opérateur, politique de peering
```

### Téléchargement automatique : `fetch_dbs.py`

```bash
python fetch_dbs.py --list                  # voir tout ce qui est disponible
python fetch_dbs.py                         # groupes par défaut
python fetch_dbs.py --only ripe             # un ou plusieurs groupes précis
python fetch_dbs.py --all                   # tout, y compris les gros groupes
python fetch_dbs.py -d /srv/ipintel-data    # autre dossier de destination
```

| Groupe | Contenu | Par défaut ? | Remarque |
|---|---|:---:|---|
| `asn` | iptoasn (plage → ASN) | ✅ | |
| `rir` | fichiers *delegated* des 5 RIR | ✅ | |
| `dbip` | DB-IP Lite City + ASN (MMDB) | ✅ | licence CC-BY 4.0 (attribution) |
| `blocklists` | FireHOL level1/2, ipsum, Feodo, blocklist.de, Emerging Threats, CINS | ✅ | |
| `ranges` | Tor, VPN/datacenter (X4BNet), AWS, GCP, Oracle, GitHub, Cloudflare | ✅ | |
| `peeringdb` | dump PeeringDB `/api/net` | ✅ | API anonyme limitée en débit |
| `maxmind` | GeoLite2 City / ASN / Country | ❌ | compte gratuit + clé requis (voir ci-dessous) |
| `ripe` | base whois RIPE découpée | ❌ | **volumineux** (plusieurs centaines de Mo) |
| `apnic` | base whois APNIC | ❌ | volumineux |

**MaxMind GeoLite2** : créez un compte gratuit sur maxmind.com, puis :

```bash
export MAXMIND_ACCOUNT_ID=123456
export MAXMIND_LICENSE_KEY=xxxxxxxxxxxxxxxx
python fetch_dbs.py --only maxmind
```

Les téléchargements sont écrits dans un fichier `.part` puis renommés : une interruption ne laisse jamais une base à moitié écrite. Un échec est affiché en rouge (`✘`) sans interrompre les autres.

> Les URL de `fetch_dbs.py` sont codées en dur dans la liste `SOURCES`. Si un fournisseur change son adresse, corrigez-la simplement à cet endroit.

### Ajouter vos propres sources à la main

Aucun script n'est nécessaire, il suffit de déposer des fichiers :

- **Un fichier MMDB** (n'importe lequel) dans `data/mmdb/` : il est interrogé automatiquement, son nom devient la clé dans les résultats.
- **Une liste noire** dans `data/blocklists/` : une IP ou un CIDR par ligne, `#` et `;` pour les commentaires. Le **nom du fichier** devient le nom de la liste (`ipsum.txt` → `ipsum`). Les lignes du type `1.2.3.4<TAB>8` ou `1.2.3.0/24 ; SBL123` sont comprises (le reste de la ligne est conservé comme détail).
- **Des plages taguées** dans `data/ranges/` : fichiers texte (un CIDR par ligne, ou CSV `début,fin,nom`) ou JSON quelconque (AWS, GCP, Oracle, GitHub… tout JSON contenant des CIDR est parcouru).

> 💡 **Le nom du fichier dans `ranges/` détermine l'indicateur affiché** : un nom contenant `tor` → `tor:…`, `vpn` → `vpn:…`, `proxy` ou `anonym` → `proxy:…`, **tout autre nom → `cloud:…`**. Nommez donc vos fichiers en conséquence (`vpn_nordvpn.txt`, `tor_exit.txt`, `aws.json`).

### Les gros fichiers ne posent pas de problème

Les bases volumineuses (RIPE, iptoasn…) sont lues en flux et **seules les lignes qui concernent vos IP sont conservées** : la consommation mémoire reste faible, même avec la base RIPE complète. Les fichiers `.gz` sont lus directement, sans décompression préalable.

---

## 4. Référence de la ligne de commande

```
python ipintel.py [fichier_ips] [options]
```

| Option | Effet |
|---|---|
| `fichier_ips` | fichier texte, une IP par ligne (facultatif avec `--sources`) |
| `-d`, `--data DIR` | dossier des bases (défaut : `./data` ou `$IPINTEL_DATA`) |
| `-o`, `--output FICHIER` | fichier de sortie ; **le format dépend de l'extension** : `.json` (défaut), `.jsonl`, `.csv`. Défaut : `<entrée>.enriched.json` |
| `--detail` | affiche, après le tableau, toutes les données brutes de chaque IP |
| `--sources` | liste les bases détectées (nombre de fichiers, taille, âge) et quitte |
| `--graph FICHIER.gexf` | exporte un graphe GEXF (nécessite `networkx`) |
| `--webui` | lance le dashboard web après l'analyse (nécessite `gradio`, `plotly`, `pandas`) |
| `--plain` | n'utilise pas `rich` (affichage ANSI simple) |
| `--no-color` | désactive les couleurs (la variable `NO_COLOR` est aussi respectée) |
| `-q`, `--quiet` | aucun affichage, écrit uniquement le fichier de sortie (idéal pour cron). Les erreurs et avertissements restent affichés |

**Exemples**

```bash
python ipintel.py ips.txt -o resultats.csv                 # pour Excel / LibreOffice
python ipintel.py ips.txt -o resultats.jsonl               # une IP par ligne, pour jq / pandas
python ipintel.py ips.txt --graph reseau.gexf              # + graphe pour Gephi
python ipintel.py ips.txt --webui                          # + dashboard
python ipintel.py ips.txt --detail --no-color > rapport.txt
python ipintel.py ips.txt -d /srv/ipintel-data -q -o /var/reports/ips.json
```

`Ctrl+C` interrompt proprement (code de sortie 130).

---

## 5. Lire les résultats

### Le tableau

| Colonne | Contenu |
|---|---|
| **IP** | adresse normalisée |
| **Pays** | code ISO + drapeau (priorité : géoloc MMDB → RPSL → RIR → iptoasn) |
| **Ville** | ville issue de la base MMDB, si disponible |
| **ASN** / **Organisation** | numéro d'AS et nom (PeeringDB → RPSL `aut-num` → iptoasn → MMDB → organisation RPSL → netname) |
| **Menace** | niveau et score de 0 à 100 (voir [§6](#6-score-de-menace)) |
| **Indicateurs** | étiquettes colorées ci-dessous |

Indicateurs :

| Étiquette | Couleur | Signification |
|---|---|---|
| `blocklist×N` | 🔴 rouge | présente dans N listes noires |
| `tor:<fichier>` | 🔴 rouge | nœud de sortie Tor |
| `vpn:<fichier>`, `proxy:<fichier>` | 🟡 jaune | plage VPN / proxy |
| `cloud:<fichier>(service/région)` | 🟡 jaune | plage cloud, CDN ou hébergeur (ex. `cloud:aws(EC2/eu-west-1)`) |
| `special:<plage>` | ⚪ gris | adresse non publique : privée RFC 1918, CGNAT, loopback, documentation, ULA… |

En bas du tableau, un encadré **Bilan** résume : nombre d'IP traitées et enrichies, listes noires, Tor/VPN/proxy, cloud, adresses privées, durée.

> Une IP **non routée** (aucun ASN trouvé) ou absente de vos bases apparaît avec des `-` : c'est normal, cela signifie « rien trouvé dans les bases présentes ».

### Le fichier JSON

```jsonc
{
  "generated": "2026-12-07T14:30:00+0100",
  "tool": "ipintel 1.1",
  "count": 3,
  "results": [
    {
      "ip": "193.0.6.139",
      "summary": {                         // la synthèse, c'est ce qu'utilisent CSV, graphe et dashboard
        "country": "NL", "city": null, "region": null, "postal": null,
        "lat": null, "lon": null, "timezone": null,
        "asn": 3333, "org": "RIPE NCC", "netname": "RIPE-NCC-LIR",
        "prefix": "193.0.0.0/21", "registry": "ripencc",
        "abuse": "abuse@ripe.net", "peeringdb_type": "Non-Profit",
        "blocklists": [], "flags": [], "reverse_pointer": "139.6.0.193.in-addr.arpa",
        "threat_assessment": { "score": 10, "niveau": "FAIBLE", "couleur": "vert", "facteurs_contributifs": [] }
      },
      // puis les données brutes de chaque source (présentes si la source a trouvé quelque chose) :
      "special": {}, "geo": {}, "iptoasn": {}, "rir": {},
      "rpsl": {}, "rpsl_route": {}, "blocklists": [], "ranges": {}, "asn_details": {}
    }
  ]
}
```

Les sections brutes permettent d'aller plus loin que la synthèse : date de création de l'allocation, `mnt-by`, plusieurs origines de route (`rpsl_route.origins`), détail des listes noires touchées, services cloud exacts, etc. Utilisez `--detail` pour les voir dans le terminal.

### Le CSV

Colonnes : `ip, country, region, city, postal, lat, lon, timezone, asn, org, netname, prefix, registry, abuse, peeringdb_type, blocklists, flags, threat_score, threat_level`. Les listes (`blocklists`, `flags`) sont séparées par `;`.

### Le JSONL

Un objet JSON par ligne, mêmes champs que `results[]` ci-dessus : pratique pour `jq`, `grep` ou un chargement en flux.

---

## 6. Score de menace

Fourni par `threat_scorer.py`. Le score est **calculé uniquement à partir des données locales**, par addition de points, plafonné à 100 :

| Règle | Points |
|---|---:|
| Chaque liste noire où l'IP figure | +15 |
| Nœud Tor | +35 |
| VPN ou proxy | +20 |
| Organisation dont le nom contient `bulletproof`, `offshore`, `anonymous`, `hosting` ou `datacenter` | +10 |
| Incohérence entre le registre et la géolocalisation | +10 |
| Réseau spécial (privé, loopback…) | +5 |

| Score | Niveau | Couleur |
|---|---|---|
| 0 – 19 | FAIBLE | 🟢 vert |
| 20 – 49 | MODÉRÉ | 🟡 jaune |
| 50 – 79 | ÉLEVÉ | 🟠 orange |
| 80 – 100 | CRITIQUE | 🔴 rouge |

Le détail se trouve dans `summary.threat_assessment` (`score`, `niveau`, `couleur`, `facteurs_contributifs`).

> **Le score est une heuristique, pas un verdict.** Une IP sur liste noire n'est pas forcément malveillante (adresse réattribuée, faux positif) et une IP « FAIBLE » n'est pas forcément saine. Adaptez les poids et les mots-clés dans `threat_scorer.py` à votre contexte : il tient en une quarantaine de lignes.

Si `threat_scorer.py` est absent, l'outil fonctionne normalement : la colonne Menace affiche `-` et le CSV, le graphe et le dashboard n'ont pas de score.

---

## 7. Export graphe (Gephi)

```bash
pip install networkx
python ipintel.py ips.txt --graph reseau.gexf
```

Le fichier GEXF s'ouvre dans [Gephi](https://gephi.org) ou Cytoscape. Le terminal affiche le nombre de nœuds et d'arêtes créés.

| Nœuds | Attributs |
|---|---|
| `IP:<adresse>` (type `ip`) | pays, ville, organisation, `blocklist_count`, `flags`, `threat_score`, `threat_level` |
| `AS<numéro>` (type `asn`) | `as_number` |
| `ORG:<nom>` (type `organization`) | `name` |
| `COUNTRY:<code>` (type `country`) | `name` |

Arêtes : `IP → ASN` (`uses_asn`), `IP → organisation` (`belongs_to`), `IP → pays` (`located_in`).

**Dans Gephi** : onglet *Aperçu*, puis *Apparence* pour colorer les nœuds par l'attribut `type` ou `threat_level`, et dimensionner par degré. Pour la disposition, essayez *ForceAtlas 2* ; les IP d'un même ASN ou d'une même organisation se regroupent, ce qui révèle les **infrastructures partagées** au sein de votre liste.

---

## 8. Dashboard web

```bash
pip install "gradio>=6" plotly pandas
python ipintel.py ips.txt --webui          # analyse puis ouvre le dashboard
python web_dashboard.py ips.enriched.json  # ou : rouvrir un résultat existant, sans refaire l'analyse
```

Ouvrez ensuite **http://127.0.0.1:7860**. Le serveur n'écoute que sur la machine locale et ne crée pas de lien public. `Ctrl+C` l'arrête.

| Onglet | Contenu |
|---|---|
| 📊 **Vue d'ensemble** | nombre d'IP, de pays et d'ASN distincts, part des listes noires et de Tor/VPN/proxy, répartition par niveau de menace, camembert du top 10 des pays |
| 🔍 **Recherche IP** | recherche en direct, exacte ou partielle (`8.8.8.8` ou `8.8`), fiche détaillée (5 résultats maximum) |
| 📋 **Tableau complet** | toutes les IP avec pays, ASN, organisation, menace, score, listes noires et indicateurs |

**À savoir pour un usage strictement hors ligne**

- Le dashboard lit le **fichier JSON enrichi** : il n'interroge pas les bases.
- Le port est fixé à `7860`. Pour en changer, appelez `launch_dashboard(json_path, port=XXXX)` depuis Python.
- Le thème demande la police *Roboto Mono* via Google Fonts : sur une machine sans Internet, le navigateur retombe sur une police monospace standard. Gradio peut par ailleurs envoyer des statistiques d'usage anonymes ; pour les couper : `export GRADIO_ANALYTICS_ENABLED=False` avant de lancer.

---

## 9. Recettes

**Ne garder que les IP sur liste noire** (avec [`jq`](https://jqlang.github.io/jq/)) :

```bash
python ipintel.py ips.txt -o r.jsonl -q
jq -r 'select(.summary.blocklists | length > 0) | .ip' r.jsonl
```

**Trier par score de menace décroissant :**

```bash
jq -r '[.ip, .summary.threat_assessment.score] | @tsv' r.jsonl | sort -k2 -nr | head -20
```

**Extraire les contacts abuse** pour signalement :

```bash
jq -r 'select(.summary.abuse) | [.ip, .summary.abuse] | @tsv' r.jsonl
```

**Charger dans pandas :**

```python
import json
import pandas as pd

with open("r.jsonl", encoding="utf-8") as fh:
    summary = pd.json_normalize([json.loads(line)["summary"] for line in fh])
print(summary.sort_values("threat_assessment.score", ascending=False).head())
```

> N'utilisez pas `pd.read_json(..., lines=True)` sur le fichier complet : le champ `special.integer` d'une IPv6 dépasse 64 bits et fait échouer pandas. Ne charger que `summary`, comme ci-dessus, évite le problème.

**Actualisation automatique** (exemple cron, tous les jours à 4 h, puis analyse du fichier de logs) :

```cron
0 4 * * *  cd /opt/IP-Intelligence && python fetch_dbs.py >> fetch.log 2>&1 && python ipintel.py /var/log/suspects.txt -q -o /var/reports/suspects.json
```

L'âge de vos bases est visible avec `python ipintel.py --sources` (vert ≤ 30 jours, jaune au-delà, rouge si le dossier est vide).

---

## 10. Dépannage

| Symptôme | Cause et solution |
|---|---|
| `○ MMDB aucune donnée dans data/mmdb/` | aucun fichier `.mmdb` : lancez `python fetch_dbs.py --only dbip` (ou `maxmind`) |
| `⚠ module 'maxminddb' absent` | `pip install maxminddb` |
| Toutes les colonnes sont à `-` | les bases sont absentes ou ne couvrent pas ces IP : vérifiez avec `--sources` |
| Une IP n'a pas d'ASN | adresse non routée (ou privée) : cas normal |
| `✘ RPSL · fichier.gz : BadGzipFile` | fichier corrompu ou téléchargement interrompu : supprimez-le et relancez `fetch_dbs.py`. Les autres sources continuent |
| `✘ … Tunnel connection failed / 403` au téléchargement | accès réseau bloqué (proxy, pare-feu) : configurez `HTTPS_PROXY` ou téléchargez les fichiers à la main dans `data/` |
| `networkx non installé` / `gradio non installé` | installez les paquets du [§1](#1-installation) |
| Le dashboard ne démarre pas avec une erreur sur `theme` | version de Gradio trop ancienne : `pip install -U "gradio>=6"` |
| Affichage illisible dans un journal ou un pipe | utilisez `--plain --no-color` (ou `-q`) |
| `ModuleNotFoundError` sur `threat_scorer` | lancez la commande depuis le dossier du dépôt, ou gardez les `.py` ensemble |

---

## Structure du dépôt

| Fichier | Rôle |
|---|---|
| `ipintel.py` | programme principal : lecture des IP, interrogation des bases, affichage, export |
| `fetch_dbs.py` | téléchargement et mise à jour des bases locales |
| `threat_scorer.py` | calcul du score de menace |
| `graph_exporter.py` | export GEXF (Gephi) |
| `web_dashboard.py` | dashboard web Gradio |

## Confidentialité et licences

- L'analyse ne fait **aucune requête réseau** ; vos adresses ne quittent jamais la machine. Le seul accès Internet est le téléchargement des bases par `fetch_dbs.py`.
- Les bases appartiennent à leurs fournisseurs et ont chacune leurs conditions d'utilisation (MaxMind GeoLite2, DB-IP Lite en CC-BY 4.0, données RIPE/APNIC, listes de blocage…). Vérifiez qu'elles conviennent à votre usage, notamment professionnel ou redistribué.
