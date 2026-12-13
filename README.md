# TideMark

[![CI](https://github.com/jerry-smrt/tidemark/actions/workflows/ci.yml/badge.svg)](https://github.com/jerry-smrt/tidemark/actions/workflows/ci.yml)

**TideMark** est un détecteur open source d'attaques **Low & Slow** conçu pour les analystes SOC. Contrairement aux règles SIEM classiques basées sur des fenêtres courtes (ex. 5 échecs en 60 secondes), TideMark conserve une mémoire persistante sur plusieurs jours ou semaines afin d'identifier les campagnes lentes, discrètes et cadencées.

## Fonctionnalités clés

- **Mémoire persistante SQLite** : corrélation multi-jours des événements par adresse IP source avec déduplication automatique lors de ré-ingestions.
- **Détection comportementale SSH (`auth`)** : persistance lente, *password spraying* lent et compromission suspecte après échecs.
- **Détection de reconnaissance lente Web (`web`)** : sondage espacé de chemins sensibles (`/.env`, `/.git/config`, `/wp-admin`, `/actuator/env`, etc.) sur logs Nginx/Apache.
- **Analyse de régularité (Beaconing)** : mesure de la dispersion médiane (MAD) pour isoler les automates cadencés sans faux positifs sur le trafic normal.
- **Règles externes YAML** : seuils, chemins sensibles et pondérations configurables dans `rules/default_rules.yaml` (avec repli automatique sur la configuration intégrée).
- **Rapports SOC prêts à partager** : export texte, JSON (`--report json` / `--json`) ou rapport d'incident Markdown horodaté (`--report markdown` + `--output`).

## Installation

    git clone https://github.com/jerry-smrt/tidemark.git
    cd tidemark
    pip install -e ".[dev]"

## Utilisation rapide

### 1. Générer et analyser des logs de démonstration

    tidemark init-sample
    tidemark analyze samples/ssh_low_slow.log

    tidemark init-web-sample
    tidemark analyze samples/web_slow_recon.log --format web

### 2. Exporter un rapport d'incident SOC en Markdown

    tidemark analyze samples/ssh_low_slow.log --report markdown
    tidemark analyze samples/ssh_low_slow.log --report markdown --output reports/incident_ssh.md

#### Exemple de sortie (--report markdown)

    # TideMark — Rapport d'incident Low & Slow

    - **Généré le :** `2026-12-13 21:38:50 UTC`
    - **Source analysée :** `samples/ssh_low_slow.log` (`auth`)
    - **Nouveaux événements ingérés :** `16`
    - **IP suspectes détectées :** `1`

    | IP Source | Sévérité | Score | Fenêtre (h) | Événements | Première activité (UTC) | Dernière activité (UTC) |
    | :--- | :--- | :---: | :---: | :---: | :--- | :--- |
    | `185.220.101.44` | **CRITICAL** | 100/100 | 37.0h | 13 | `2026-12-10T02:00:00+00:00` | `2026-12-11T15:00:00+00:00` |

### 3. Options de la commande tidemark analyze

- `--format {auth,web}` (défaut : `auth`) : format des logs en entrée.
- `--db <chemin>` (défaut : `tidemark_state.db`) : chemin de la base SQLite persistante.
- `--rules <chemin>` (défaut : `rules/default_rules.yaml`) : fichier YAML de règles personnalisées.
- `--year <année>` (défaut : `2026`) : année de référence pour les timestamps syslog SSH.
- `--report {text,markdown,json}` (défaut : `text`) : format de sortie du rapport.
- `--output <chemin>` : écrit le rapport généré dans le fichier spécifié.
- `--json` : raccourci équivalent à `--report json`.

## Tests

    pytest

## Licence

Distribué sous licence **MIT**. Voir le fichier `LICENSE` pour plus d'informations.
