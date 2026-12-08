# Cyber & Cloud Watch

Pipeline automatisé de veille cybersécurité et disponibilité Cloud, écrit en Python 3.12 sans dépendance externe et exécuté via GitHub Actions. Les alertes filtrées sont envoyées sur Telegram, archivées au format Markdown dans `digests/` et optionnellement synchronisées vers Notion.

Maintenu par **Kenmeugne Calixte** (`Franck2040`).

## Fonctionnement

| Workflow | Fréquence (UTC) | Rôle |
| :--- | :--- | :--- |
| `.github/workflows/cyber-watch.yml` | `05:30` et `17:00` chaque jour | Collecte complète (vulnérabilités, actualités cyber, incidents Cloud), dédoublonnage, synthèse et envoi Telegram |
| `.github/workflows/cloud-outage-watch.yml` | Toutes les 30 min, lun–ven (`07:00–18:30`) | Surveillance rapide des pannes Cloud (Cloudflare, GitHub, Azure) avec alerte immédiate en cas de nouvel incident |

- **Dédoublonnage persistant** : chaque alerte ou CVE publiée est enregistrée dans `state/seen.json` et commitée automatiquement. Les avis redondants (par exemple les bulletins multi-distributions du noyau Linux) sont regroupés.
- **Synthèse IA avec repli local** : si `GEMINI_API_KEY` est configurée, les résumés sont rédigés en français via l'API Gemini (avec bascule automatique sur plusieurs modèles puis repli local sans clé).

## Sources surveillées

- **Avis et vulnérabilités** : CERT-FR (Avis, Alertes, CTI), CISA KEV (exploitation active).
- **Statuts Cloud** : Cloudflare Status, GitHub Status, Azure Status.
- **Actualités sécurité** : BleepingComputer, The Hacker News, IT-Connect Sécurité.

## Structure du dépôt

```text
config/sources.json    Configuration des flux RSS, API et mots-clés
src/watch.py           Moteur de collecte, filtrage, synthèse et notification
digests/               Historique quotidien des veilles en Markdown et latest.md
state/seen.json        État de dédoublonnage des éléments déjà diffusés
tests/                 Tests unitaires Python
docs/configuration.md  Guide détaillé de déploiement et secrets GitHub
```

## Démarrage rapide

```bash
python3 -m unittest discover -s tests -v
python3 src/watch.py --mode all --dry-run
```

Pour configurer vos propres secrets (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `GEMINI_API_KEY`), consultez [docs/configuration.md](docs/configuration.md).

## Limite connue

Microsoft ne fournit plus de flux RSS public non authentifié pour Microsoft 365 (`status.cloud.microsoft/m365/`). En contexte d'entreprise, ce suivi nécessite l'API **Microsoft Graph Service Health** (`ServiceHealth.Read.All`).
