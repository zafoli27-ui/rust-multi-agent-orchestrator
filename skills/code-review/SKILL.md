---
name: code-review
scope: dev
origin: custom
license: repository-local
---

# Code Review

Priorité : skill de développement uniquement (jamais injecté dans les bots en production).

## Grille de revue systématique
1. **Sécurité et OpSec :**
   - Validation stricte des entrées et autorisations (`TELEGRAM_CHAT_ID`, `TELEGRAM_USER_ID`).
   - Zéro fuite de secret (`.env`, tokens, URLs contenant des jetons, logs d'erreurs `reqwest` bruts, ligne de commande de processus).
   - Isolation des données externes non fiables (neutralisation des balises de délimitation anti-injection).
   - Aucune commande système destructrice ; drapeau `CREATE_NO_WINDOW` sur les sous-processus Windows.
2. **Fiabilité et gestion d'erreurs :**
   - Vérification des statuts HTTP, timeouts explicites, backoff sur erreurs réseau/JSON (pas de boucle serrée CPU).
   - Garde-fous sur les fichiers générés (ex. en-tête `%PDF-` et taille minimale).
   - Gestion propre des cas limites (entrées vides, UTF-8 multi-octets, fichiers absents).
3. **Maintenabilité et dépendances :**
   - Pas de dépendance lourde ajoutée inutilement ; `Cargo.lock` unique à la racine.
   - Zéro avertissement `clippy` (`-D warnings`), formatage `rustfmt` propre, tests unitaires couvrant les comportements critiques.
4. **Restitution :**
   - Lister chaque constat avec sévérité, preuve factuelle (fichier/ligne/commande) et correction concrète, sans emphase inutile.
