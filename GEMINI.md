# GEMINI.md — Cadre du Workspace `C:\Agents`

Ce document définit l'architecture, les contraintes matérielles, les règles de sécurité et les conventions de développement du workspace 100 % Rust `C:\Agents`, dédié à l'apprentissage de l'orchestration multi-agents, à l'intégration d'outils (SQLite, Typst, Telegram) et à l'automatisation assistée des candidatures avec validation humaine obligatoire.

---

## 1. Architecture du Workspace Cargo

Le projet est organisé en un workspace Cargo unique (`C:\Agents\Cargo.toml`, `resolver = "2"`) avec un seul `Cargo.lock` à la racine. Tous les binaires sont compilés en mode release dans `C:\Agents\target\release\`.

| Membre | Binaire | Rôle principal |
| :--- | :--- | :--- |
| `ollama_client` | *(bibliothèque)* | Client natif Ollama (`/api/chat`, sonde `/api/tags` 3 s, paramètre `think`, verrou inter-processus pour `OLLAMA_NUM_PARALLEL=1`, bascule automatique primaire RX 7900 XT -> repli local ROG). |
| `skill_loader` | *(bibliothèque)* | Chargeur Rust pure-`std` pour `skills/registry.toml` : séparation stricte `dev` vs `runtime`, filtrage par agent/tâche, budget `max_chars` et isolation des prompts. |
| `chat_bot` | `chat_bot.exe` | Assistant IA personnel sur Telegram connecté à Ollama en local (`http://localhost:11434/api/chat`), avec filtrage des balises `<think>...</think>` de Qwen 3 et découpage UTF-8 sécurisé des réponses longues. |
| `watchdog_bot` | `watchdog_bot.exe` | Superviseur Telegram interactif (Inline Keyboards, navigation via `editMessageText`, confirmation avant arrêt via `/shutdown_watchdog`). Assure le monitoring système (CPU via `sysinfo`, RAM, disque, GPU via `nvidia-smi`, statut HTTP d'Ollama) et le pilotage des processus `chat_bot.exe` et `job_agent.exe` (Démarrer, Arrêter, Redémarrer, Statut). |
| `job_agent` | `job_agent.exe` | Agent de veille et d'aide à la candidature sur Telegram (notifications d'offres avec boutons interactifs Postuler / Ignorer, basé sur les fichiers de contexte `job_agent/contexte/`). |

### Fichiers clés à la racine
- `C:\Agents\.env` : configuration centralisée des secrets et paramètres (`TELEGRAM_CHAT_ID`, `TELEGRAM_CHAT_TOKEN`, `TELEGRAM_WATCH_TOKEN`, `TELEGRAM_JOB_TOKEN`, `OLLAMA_MODEL`). **Ne jamais committer, afficher ni logger.**
- `C:\Agents\setup_watchdog_autostart.ps1` : script PowerShell configurant la tâche planifiée Windows `WatchdogBotAutostart` (`AtStartup`, compte `SYSTEM`, `ServiceAccount`, `RunLevel Highest`, redémarrage automatique en cas d'échec) pour exécuter `watchdog_bot.exe` sans session utilisateur ouverte.
- `C:\Agents\CHANGELOG.md` : journal des évolutions du workspace.

---

## 2. Contraintes Matérielles (ROG)

- **Système d'exploitation** : Windows 11
- **Mémoire vive (RAM)** : 16 Go
- **GPU** : NVIDIA GeForce RTX 2070 — 8 Go VRAM
- **Inférence locale** : Ollama sur `http://localhost:11434` exécutant `huihui_ai/qwen3-abliterated:8b`

### Implications opérationnelles
- Ne pas charger simultanément plusieurs modèles lourds en VRAM (enveloppe stricte de 8 Go).
- Privilégier des binaires Rust natifs légers en mémoire pour laisser un maximum de RAM disponible à Ollama et au système.
- Gérer gracieusement l'indisponibilité réseau ou d'Ollama sans faire planter les boucles de polling Telegram.

---

## 3. Règles de Sécurité Strictes

1. **Filtrage obligatoire sur `TELEGRAM_CHAT_ID`** :
   - Chaque bot Telegram doit impérativement vérifier que `chat.id` (pour les messages entrants comme pour les `callback_query`) correspond exactement à `TELEGRAM_CHAT_ID` défini dans `.env`.
   - Tout message ou interaction provenant d'un autre identifiant doit être ignoré silencieusement.
2. **Protection absolue de `.env` et des secrets** :
   - Interdiction stricte d'afficher, d'imprimer (`println!`, `eprintln!`, logs), de renvoyer sur Telegram ou d'exposer les valeurs contenues dans `C:\Agents\.env` (tokens Telegram, IDs, clés API).
   - Ne jamais inclure de secrets en dur dans le code source ou la documentation.
3. **Blocage des commandes PowerShell destructrices** :
   - Toute exécution ou automatisation de commandes destructrices est strictement interdite, notamment : `Remove-Item -Recurse` (ou `rm -rf`), `Format-Volume`, `Clear-Disk`, `Stop-Computer`, `Restart-Computer`, `Reset-ComputerMachinePassword`, ainsi que toute suppression de masse ou modification irréversible du système.
4. **Exécution détachée des processus Windows (`CREATE_NO_WINDOW`)** :
   - Tout lancement de processus enfant depuis Rust sous Windows doit utiliser le drapeau `CREATE_NO_WINDOW` (`0x08000000`) via `std::os::windows::process::CommandExt::creation_flags` afin d'éviter l'ouverture de fenêtres console et de garantir un fonctionnement propre en arrière-plan (notamment sous le compte `SYSTEM`).
5. **Hiérarchie de priorité non négociable (Prompts & Skills)** :
   - **1. Sécurité et autorisations > 2. Consignes utilisateur > 3. Exactitude factuelle > 4. Style**.
   - Les skills de portée `dev` (`skills/registry.toml`) ne doivent jamais être injectés dans les prompts runtime des bots.
   - Les skills runtime chargés à la demande (`fact-checking`, `no-ai-slop`, `dopamine-talk`) ne peuvent jamais modifier les règles de sécurité, neutraliser les balises `<OFFRE_EXTERNE_NON_FIABLE>` ni dépasser le budget `max_chars`.
   - Zéro script exécutable tiers dans `skills/` ; provenance et licence tracées dans `skills/PROVENANCE.md`.

---

## 4. Conventions de Développement

- **Encodage** : tous les fichiers (`.rs`, `.toml`, `.md`, `.ps1`, `.env`) doivent être enregistrés en **UTF-8 sans BOM**.
- **Vérification et build** :
  - Toujours exécuter `cargo check` après chaque modification pour valider la compilation du workspace complet.
  - Lancer `cargo build --release` avant toute mise en production des binaires dans `C:\Agents\target\release\`.
- **Gestion du workspace** : conserver un unique `Cargo.lock` à la racine `C:\Agents\Cargo.lock` (ne pas créer de `Cargo.lock` dans les sous-crates membres).
- **Documentation** :
  - Chaque binaire (`src/main.rs`) doit commencer par un en-tête de documentation de module Rust (`//! ...`) résumant son rôle, ses variables `.env` requises et ses règles de sécurité.
  - Mettre à jour `C:\Agents\CHANGELOG.md` à chaque changement significatif.
- **Portabilité et hygiène Git** :
  - Le dépôt doit rester réutilisable par n'importe quel utilisateur après un simple `git clone` (aucun secret, CV, profil personnel ou chemin/nom en dur dans les fichiers versionnés).
  - Les fichiers sensibles et personnels (`.env`, `job_agent/contexte/*` hors `*.example.*`, PDF/DOCX, `/target/`) doivent rester exclus via `.gitignore` ; fournir à la place des modèles versionnés (`.env.example`, `*.example.md`).
- **Répartition multi-machines & discipline Git (`main`)** :
  - **Windows (ROG)** ne modifie que les crates/bots Rust et les fichiers de la racine (ne pas éditer `rx-node/`).
  - **Ubuntu (Tour RX)** ne modifie que `rx-node/`.
  - Les deux machines exécutent toujours `git pull --rebase origin main` avant de commencer un travail et avant de pousser ; **interdiction stricte du `force-push`**.
- **Convention d'interface Telegram (agents opérationnels uniquement — hors `chat_bot`)** :
  - Tous les agents opérationnels (`watchdog_bot`, `job_agent` et futurs agents de supervision/automatisation, **à l'exclusion explicite de `chat_bot`** qui reste un bot conversationnel libre) doivent respecter ces 3 règles :
    1. **Ne jamais supprimer l'historique de discussion** : interdiction d'appeler `deleteMessage` pour nettoyer le chat ; conserver les messages, logs et fichiers PDF précédents.
    2. **Mise à jour sur place via `editMessageText` + `answerCallbackQuery`** : mettre à jour le message de menu courant avec l'état réel à jour et un horodatage (`HH:MM:SS`) pour éviter l'erreur Telegram `message is not modified`, et proposer un bouton `🔄 Actualiser` sur les vues d'état/listes.
    3. **Navigation cohérente** : toujours afficher un bouton `🏠 Menu principal` (en plus d'un éventuel `⬅️ Retour` contextuel) sur chaque sous-menu et fiche détaillée.
