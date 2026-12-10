---
name: dopamine-changelog
scope: dev
origin: https://github.com/AnnenkovLabs/dopamine-talk (commit 28cfe2c96b8d69340adb4bbe8839f5f0369850ae)
license: MIT (Copyright (c) 2026 AnnenkovLabs)
---

# Dopamine Changelog (adaptation factuelle)

Priorité : skill de développement uniquement, jamais injecté dans les bots en production. Subordonné à l'exactitude factuelle.

## Règles de rédaction de `CHANGELOG.md`
- **Langue :** français (langue du journal `CHANGELOG.md` du workspace), ton sobre et direct.
- **Impact concret (`Avant -> Après`) :** privilégier l'effet réel pour l'opérateur (sécurité renforcée, fiabilité, bug corrigé, nouveau contrôle) plutôt qu'une simple liste de refactorings internes.
- **Précision des versions et correctifs :** utiliser uniquement les numéros de version réels du dépôt. Ne jamais inventer de labels marketing (`v2`, `Pro`, `Next-Gen`).
- **Zéro invention :** ne jamais fabriquer de gain chiffré non mesuré, de benchmark fictif ni d'identifiant CVE non vérifié. Si une dépendance est mise à jour pour sécurité, indiquer les versions exactes `ancienne -> nouvelle`.
- **Format symptôme -> comportement corrigé :** pour les correctifs, décrire le dysfonctionnement observé puis le comportement rétabli.
- **Pas de superlatifs ni d'emphase promotionnelle.**
