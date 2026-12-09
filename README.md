# Rust Multi-Agent Orchestrator

Workspace **100 % Rust** léger, modulaire et orienté **OpSec** orchestrant des agents autonomes pilotés via **Telegram**, avec inférence **LLM locale ou hybride**, persistance **SQLite** et génération documentaire **Typst**.

---

## Architecture du Workspace

Le dépôt est structuré autour d'un unique workspace Cargo (`Cargo.toml`, `resolver = "2"`) produisant trois binaires natifs optimisés dans `target/release/` :

```
                        ┌─────────────────────────┐
                        │     Telegram Bot API    │
                        │ (filtré TELEGRAM_CHAT_ID)│
                        └────────────┬────────────┘
                                     │
          ┌──────────────────────────┼──────────────────────────┐
          ▼                          ▼                          ▼
┌───────────────────┐     ┌─────────────────────┐     ┌───────────────────┐
│   watchdog_bot    │     │      job_agent      │     │     chat_bot      │
│ Superviseur 24/7  │────▶│ Veille & Candidat.  │     │ Assistant IA libre│
│ • CPU/RAM/GPU/Disk│     │ • Collecte QC/CA    │     │ • Fenêtre mémoire │
│ • Statut Ollama   │     │ • SQLite + Dédup    │     │ • Filtre <think>  │
│ • Start/Stop/PID  │     │ • Scoring IA /100   │     │ • Découpage UTF-8 │
│ • Push GitHub     │     │ • CV & Lettres PDF  │     │                   │
└───────────────────┘     └──────────┬──────────┘     └─────────┬─────────┘
                                     │                          │
                                     ▼                          ▼
                          ┌───────────────────────────────────────────┐
                          │   Cerveau LLM configurable via `.env`     │
                          │ • Ollama local (GPU / CPU)                │
                          │ • Serveur Ollama / llama-server distant   │
                          │ • API externe (ex. Gemini API)            │
                          └───────────────────────────────────────────┘
```

### Membres du workspace

| Crate | Binaire | Rôle |
| :--- | :--- | :--- |
| **`watchdog_bot`** | `watchdog_bot.exe` | Superviseur Telegram interactif (Inline Keyboards, mise à jour sur place via `editMessageText`, monitoring CPU/RAM/Disque/GPU `nvidia-smi` + Ollama, pilotage détaché `CREATE_NO_WINDOW` de `chat_bot` et `job_agent`, résilience réseau au boot Windows `SYSTEM`, sauvegarde GitHub avec contrôle OpSec). |
| **`job_agent`** | `job_agent.exe` | Agent de veille d'offres et d'aide à la candidature : lecture du contexte privé (`profil.md`, `criteres.md`, `instructions.md`, `cv_master.json`), filtrage géographique/métier déterministe pré-LLM, mémoire SQLite (`jobs.db` + `cv_registry`), scoring `/100`, pagination mobile 5 offres/page, réutilisation déterministe de CV existants et génération PDF ATS-friendly via **Typst**. |
| **`chat_bot`** | `chat_bot.exe` | Assistant conversationnel libre connecté à Ollama (local ou distant), avec gestion de fenêtre glissante d'historique (`/info`, `/clear`), suppression des balises `<think>...</think>` et découpage UTF-8 sécurisé. |

---

## Stack Technique

- **Langage & Runtime** : Rust (Edition 2024), `tokio` (async), `reqwest` (`rustls`), `serde` / `serde_json`, `regex`, `chrono`
- **Persistance locale** : SQLite embarqué via `rusqlite` (`bundled`, zéro DLL externe)
- **Monitoring système** : `sysinfo` + `nvidia-smi` + sonde HTTP Ollama
- **Génération PDF** : **Typst** avec gabarits ATS-friendly (`job_agent/templates/cv.typ` et `lettre.typ`), fusion déterministe `cv_master.json` + patch IA, et garde-fous anti-hallucination / taille minimale (`>= 25 Ko`)
- **Inférence IA hybride** : configurable dans `.env` (Ollama local, serveur distant sur réseau local/Tailscale ou API Gemini)

---

## Principes de Sécurité & OpSec

1. **Verrouillage strict sur `TELEGRAM_CHAT_ID`** : chaque bot vérifie systématiquement que l'identifiant du chat entrant (messages et `callback_query`) correspond exactement à `TELEGRAM_CHAT_ID`. Tout autre expéditeur est ignoré silencieusement.
2. **Cloisonnement strict des secrets et données personnelles** :
   - Aucun secret, CV, profil candidat, base SQLite ni PDF généré n'est versionné (exclus par `.gitignore` et vérifiés automatiquement par `scripts/push_github.ps1` avant chaque `git push`).
   - Seuls des modèles anonymes (`*.example.*`) sont publiés dans le dépôt.
3. **Anti-prompt-injection & anti-hallucination** :
   - Tout contenu extrait d'une offre externe est isolé entre balises `<OFFRE_EXTERNE_NON_FIABLE>...</OFFRE_EXTERNE_NON_FIABLE>` et traité comme donnée non fiable.
   - Les données factuelles du CV proviennent exclusivement de `cv_master.json` (jamais regénérées de zéro par le LLM).
4. **Validation humaine (Human-in-the-Loop)** : aucune action externe engageante sans validation explicite sur Telegram ; aucun contournement de CAPTCHA ou de barrière d'authentification.
5. **Exécution Windows sécurisée** : tous les sous-processus lancés depuis Rust utilisent `CREATE_NO_WINDOW` (`0x08000000`) ; aucune commande système destructrice.

---

## Démarrage Rapide (Réutilisation Portable)

1. **Cloner le dépôt** :
   ```powershell
   git clone https://github.com/zafoli27-ui/rust-multi-agent-orchestrator.git
   cd rust-multi-agent-orchestrator
   ```
2. **Configurer vos variables locales** :
   - Copier `.env.example` en `.env` et renseigner vos tokens Telegram (`@BotFather`), votre `TELEGRAM_CHAT_ID` et votre backend LLM (`OLLAMA_URL` / `OLLAMA_MODEL` ou `GEMINI_API_KEY`).
3. **Configurer le contexte `job_agent`** :
   - Dans `job_agent/contexte/`, copier les modèles `*.example.*` vers :
     - `profil.md`
     - `criteres.md`
     - `instructions.md`
     - `cv_master.json`
   - Installer [Typst](https://github.com/typst/typst) si vous utilisez la génération PDF.
4. **Compiler en mode release** :
   ```powershell
   cargo build --release
   ```
5. **Démarrage automatique Windows (optionnel, PowerShell Administrateur)** :
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\fix_watchdog_autostart.ps1
   ```
6. **Sauvegarde GitHub sécurisée (avec contrôle OpSec + `cargo check`)** :
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\push_github.ps1 -Message "feat: ma modification"
   ```

---

## Feuille de route `job_agent`
- **Phase 1** *(terminée)* : contexte privé, mots-clés dynamiques, mémoire SQLite, collecte multi-sources Québec/Canada, scoring `/100` et interface Telegram paginée.
- **Phase 2** *(terminée)* : analyse ATS, séparation `cv_master.json`, registre `cv_registry` avec réutilisation déterministe et génération CV/lettres PDF via Typst.
- **Phase 3** *(à venir)* : suivi par courriel dédié (IMAP/SMTP en Rust) et assistance de candidature.
- **Phase 4** *(à venir)* : candidatures spontanées ciblées avec validation Telegram.
