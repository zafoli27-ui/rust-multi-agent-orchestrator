# Changelog

Toutes les modifications notables du workspace `C:\Agents` sont documentées dans ce fichier.

Le format s'inspire de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).

## [Unreleased]

### Ajouté
- Documentation de cadrage du workspace dans `GEMINI.md` (architecture Cargo, contraintes matérielles ROG, règles de sécurité strictes, conventions et portabilité Git).
- Initialisation de `CHANGELOG.md`.
- En-têtes de documentation de module Rust (`//! ...`) dans `chat_bot/src/main.rs`, `watchdog_bot/src/main.rs` et `job_agent/src/main.rs`.
- Initialisation du dépôt Git local avec `.gitignore` (excluant `.env`, `/target/` et les données personnelles de `job_agent/contexte/`) et modèle `.env.example`.
- Architecture `job_agent/AGENTS.md` (100 % Rust, feuille de route en 4 phases) et modèles réutilisables `job_agent/contexte/*.example.md` (`profil`, `criteres`, `instructions`) pour rendre l'auto-postulateur portable.
- **`job_agent` (Phase 2)** : gabarits Typst ATS-friendly soignés (`job_agent/templates/cv.typ` et `lettre.typ`), module `job_agent/src/pdf_gen.rs` (`analyser_offre`, `generer_cv_pdf` avec réutilisation intelligente d'un CV existant dès `fit_score >= 85` via `job_agent/memoire/cv_index.json` ou `contexte/cv_base.pdf`, `generer_lettre_pdf`, nommage neutre `CV_<Nom>_<ID>.pdf` / `Lettre_<Nom>_<ID>.pdf`, nettoyage des placeholders, règle anti-hallucination stricte et exécution `CREATE_NO_WINDOW`), envoi direct des PDF sur Telegram via `sendDocument` depuis `✅ Postuler` et commande `/generate <id>` (plus CLI `--generate <id>` / `--generate-top`).
- **`job_agent` (Phase 1)** : chargement automatique du contexte privé (`profil.md`, `criteres.md`, `instructions.md`), extraction dynamique des mots-clés et requêtes (avec exclusion des noms de fichiers/dossiers), mémoire SQLite locale (`job_agent/memoire/jobs.db`), collecteur multi-sources Québec/Canada (Guichet-Emplois Canada, Adzuna Canada optionnel, Remotive), scoring `/100` via LLM configurable (Ollama local/RX 7900 XT ou Gemini API + repli heuristique), bot Telegram filtré sur `TELEGRAM_CHAT_ID` (`/offres` avec consultation et repêchage des offres validées/écartées via `editMessageText`, `/scan`, `/keywords`, `/stats`, boutons interactifs) et mode CLI `--scan-once --dry-run`.

### Modifié
- **`job_agent` (listes d'offres paginées & boutons descriptifs)** : remplacement du mur de texte et des boutons `#ID` par 1 bouton descriptif pleine largeur par offre (`🔥 88% | Titre • Entreprise`, 5 offres par page), barre de pagination (`⬅️ Préc.` | `1/2` | `Suiv. ➡️`), barre fixe (`🔄 Actualiser` | `⬅️ Retour` | `🏠 Menu principal`) et retour contextuel à la même page depuis chaque fiche détaillée (`⬅️ Retour à la liste`).
- **Convention UI Telegram (agents opérationnels — hors `chat_bot`)** : documentée dans `GEMINI.md` et appliquée à `watchdog_bot` et `job_agent` (aucune suppression d'historique, mise à jour sur place via `editMessageText` + horodatage `HH:MM:SS`, boutons `🔄 Actualiser` et `🏠 Menu principal` sur tous les sous-menus/fiches ; stabilisation 800 ms + affichage réel des PID dans `watchdog_bot`, et mise à jour sur place de `💾 Sauvegarder` / `❌ Ignorer` dans `job_agent`).
- **`job_agent` (correctif liens Jobillico)** : correction de l'extraction d'URL dans `collector.rs` (prise en charge des fiches directes `/fr/offre-d-emploi/...` nettoyées, des liens partenaires `data-partner-redirect-link` pour les cartes `href="#"` type Novipro/CCQ, et repli garanti vers une URL de recherche valide) + routine `repair_jobillico_urls()` au démarrage dans `db.rs` pour réparer automatiquement les URLs Jobillico existantes dans `jobs.db`.
- **`job_agent` (filtrage dur & sources locales Québec)** : filtre géographique déterministe pré-LLM (`is_location_allowed`) limité au Grand Montréal, à la Montérégie et au télétravail Québec/Canada (exclusion `Americas`/`LATAM`/`USA` et hors-région) ; filtre métier anti-hors-sujet (`is_off_topic_role`, plafonné à 25/100) ; relèvement de `JOB_MIN_SCORE` par défaut de `55` à `70` ; élargissement des requêtes locales (`context.rs` / `criteres.md`), ciblage Guichet-Emplois sur `fprov=QC` (jusqu'à 25 résultats/requête), ajout du collecteur **Jobillico QC**, restriction de **Remotive** aux catégories `devops`/`information-technology` (CA/Worldwide), et nettoyage automatique des offres hors-zone/hors-sujet dans `jobs.db` au démarrage.
- **`job_agent` (Phase 2 — fiabilisation `cv_master.json` & `cv_registry`)** : séparation stricte entre données factuelles (`job_agent/contexte/cv_master.json`, modèle public `cv_master.example.json`) et petit patch de personnalisation IA fusionné en Rust ; garde-fous pré/post-compilation (`experiences`/`formations`/`competences` non vides et PDF >= 25 Ko) ; registre SQLite `cv_registry` avec réutilisation déterministe (>= 75 % mots-clés ATS ou même famille de poste, plus support `cv_base_fr.pdf`/`cv_base_en.pdf`) ; déduplication SQLite ignorant les suffixes `(TI)`/`(QC)` ; lettre de motivation fiabilisée (`Madame, Monsieur,`, garde-fou anti-hallucination de certifications et accords grammaticaux).
- **`job_agent` (correctifs veille & PDF)** : filtre géographique strict privilégiant Longueuil, Montérégie, Grand Montréal et télétravail Québec (exclusion des postes présentiels hors région) ; déduplication SQLite renforcée sur le triplet normalisé `(entreprise, titre, lieu)` avec nettoyage automatique des doublons existants ; règles anti-hallucination renforcées sur les formations/certifications et suppression de tout doublon `Objet:` dans les lettres Typst.
- **`chat_bot`** : optimisation des appels Ollama (`num_ctx` configurable à `8192`, `temperature` à `0.6`, `top_p`, `top_k`, `repeat_penalty`), fenêtre glissante d'historique (20 messages max), prompt système générique et configurable (`ASSISTANT_SYSTEM_PROMPT`), endpoint configurable (`OLLAMA_URL`) pour futur hébergement distant, commande `/info`, et protection de l'historique en cas d'erreur Ollama.

### Supprimé
- Suppression du fichier doublon `job_agent/Cargo.lock` (le workspace utilise `C:\Agents\Cargo.lock`).

## [0.1.0] - Initialisation du socle 100 % Rust

### Ajouté
- **Socle système** : configuration de l'environnement Windows 11 (accès SSH, `PATH`, toolchain Rust/Cargo) et fichier centralisé `C:\Agents\.env`.
- **Workspace Cargo** : mise en place du workspace 100 % Rust regroupant `chat_bot`, `watchdog_bot` et `job_agent`, compilés en `--release` dans `target/release/`.
- **`chat_bot`** : binaire Rust connecté à Telegram et à Ollama en local (`huihui_ai/qwen3-abliterated:8b`), avec filtrage sur `TELEGRAM_CHAT_ID`, suppression des balises `<think>` et découpage UTF-8 sécurisé des longs messages.
- **`watchdog_bot`** : binaire Rust de supervision Telegram avec Inline Keyboards, navigation dynamique via `editMessageText`, confirmation pour `/shutdown_watchdog`, suivi des performances système (CPU via `sysinfo`, RAM, disque, GPU via `nvidia-smi`, statut HTTP d'Ollama sur le port `11434`), contrôle des processus `chat_bot.exe` et `job_agent.exe` en mode détaché `CREATE_NO_WINDOW` (`0x08000000`) et chargement de `C:/Agents/.env`.
- **Démarrage automatique** : script PowerShell `setup_watchdog_autostart.ps1` créant la tâche planifiée Windows `WatchdogBotAutostart` (`AtStartup`, `SYSTEM`, `ServiceAccount`, `RunLevel Highest`, avec redémarrage automatique en cas d'échec).
- **`job_agent`** : prototype initial de notification d'offres sur Telegram avec boutons interactifs (`Postuler` / `Ignorer`).
