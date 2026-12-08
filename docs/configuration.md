# Guide de configuration

Ce guide détaille la mise en place des secrets GitHub Actions et des tests locaux pour `cyber-cloud-watch`.

## 1. Secrets Telegram (obligatoire)

1. Dans Telegram, recherchez `@BotFather` (compte officiel vérifié) et démarrez la conversation.
2. Exécutez `/newbot`, choisissez un nom d'affichage et un identifiant se terminant par `bot`, puis copiez le jeton (`TELEGRAM_BOT_TOKEN`).
3. Ouvrez le lien `t.me/<votre_bot>` fourni par BotFather et cliquez sur **Démarrer** afin d'autoriser le bot à vous écrire.
4. Récupérez votre identifiant numérique (`TELEGRAM_CHAT_ID`) via `@userinfobot` ou l'API `getUpdates` de Telegram.
5. Dans le dépôt GitHub, ouvrez **Settings > Security > Secrets and variables > Actions** puis ajoutez `TELEGRAM_BOT_TOKEN` et `TELEGRAM_CHAT_ID`.

## 2. Synthèse IA en français (optionnel)

Sans clé IA, le script formate les alertes localement. Pour activer la synthèse éditoriale en français via Gemini :

1. Créez une clé API sur `https://aistudio.google.com/apikey`.
2. Ajoutez le secret `GEMINI_API_KEY` dans **Settings > Security > Secrets and variables > Actions**.

## 3. Archivage Notion (optionnel)

Pour archiver chaque alerte dans une base Notion, ajoutez également les secrets suivants :

- `NOTION_TOKEN` : jeton d'intégration interne Notion.
- `NOTION_DATABASE_ID` : identifiant de la base cible.

## 4. Déclenchement manuel et tests locaux

Pour tester un envoi depuis GitHub sans attendre le cron :

1. Ouvrez l'onglet **Actions** puis sélectionnez **Cyber & Cloud Daily Watch**.
2. Cliquez sur **Run workflow**, choisissez le mode (`all`, `cyber` ou `cloud`) et cochez `dry_run` pour un essai sans envoi Telegram ni modification de `state/seen.json`.

En local :

```bash
python3 -m unittest discover -s tests -v
python3 src/watch.py --mode all --dry-run
```
