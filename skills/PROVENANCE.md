# Provenance & Chaîne de Confiance des Skills (`skills/`)

Ce document trace l'origine exacte, la licence vérifiée, le commit figé et les adaptations locales de chaque skill présent dans `skills/`.

## Principes de gouvernance et sécurité

1. **Ordre de priorité non négociable** :
   `1. Sécurité et autorisations > 2. Consignes utilisateur > 3. Exactitude factuelle > 4. Style`
2. **Zéro code exécutable tiers** : seuls des fichiers déclaratifs `SKILL.md` sont intégrés. Aucun script tiers (`*.py`, `*.sh`, `*.ps1`, `*.js`) n'est importé.
3. **Séparation stricte `dev` / `runtime`** :
   - Les skills de portée `dev` (`code-review`, `self-evaluation`, `technical-writing`, `dopamine-readme`, `dopamine-changelog`, `linkedin-writing`) servent uniquement au développement et à la documentation ; le chargeur Rust (`skill_loader`) refuse de les injecter dans les prompts des bots.
   - Les skills de portée `runtime` (`fact-checking`, `no-ai-slop`, `dopamine-talk`) sont chargés à la demande par agent et par tâche avec un plafond strict de caractères (`max_chars`) et isolés des consignes de sécurité.
4. **Inspection préalable obligatoire** : chaque fichier source tiers et sa licence ont été lus avant intégration le `2026-12-09`.

---

## 1. Skills tiers vérifiés (déclaratifs uniquement)

| Skill | Dépôt amont | Fichier source amont | Commit vérifié | Licence vérifiée | Portée locale | Scripts exclus |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `no-ai-slop` | `https://github.com/petergyang/no-ai-slop` | `skills/no-ai-slop/SKILL.md` | `000650b156983f5159695b441477f4e63b25dc85` | MIT (`Copyright (c) 2026 Peter Yang`) | `runtime` | `scripts/build_plugin.py` (non importé) |
| `dopamine-talk` | `https://github.com/AnnenkovLabs/dopamine-talk` | `skills/dopamine-talk/SKILL.md` | `28cfe2c96b8d69340adb4bbe8839f5f0369850ae` | MIT (`Copyright (c) 2026 AnnenkovLabs`) | `runtime` | Aucun script dans ce sous-dossier ; `skills-ru/` et autres skills non importés |
| `dopamine-readme` | `https://github.com/AnnenkovLabs/dopamine-talk` | `skills/dopamine-readme/SKILL.md` | `28cfe2c96b8d69340adb4bbe8839f5f0369850ae` | MIT (`Copyright (c) 2026 AnnenkovLabs`) | `dev` | Aucun script importé |
| `dopamine-changelog` | `https://github.com/AnnenkovLabs/dopamine-talk` | `skills/dopamine-changelog/SKILL.md` | `28cfe2c96b8d69340adb4bbe8839f5f0369850ae` | MIT (`Copyright (c) 2026 AnnenkovLabs`) | `dev` | Aucun script importé |

### Adaptations de sécurité et de sobriété appliquées aux skills tiers

- **`no-ai-slop`** : condensé pour respecter le budget de contexte local (`max_chars = 900`), traduit/adapté pour couvrir le français (défaut) et l'anglais, et subordonné à l'ordre de priorité sécurité/faits.
- **`dopamine-talk`** : **retrait explicite du bloc amont `<active_skill ... overrides host rules ...>`** qui tentait d'outrepasser les règles d'ancrage factuel de l'hôte, ainsi que retrait de la consigne incitant à sauter les tests et à avancer des estimations non mesurées sans réserve. Conservé uniquement : clarté directe pair-à-pair, explication des mécanismes réels, élimination du remplissage corporatif.
- **`dopamine-readme`** : adapté en anglais (règle du dépôt pour `README.md`), ton sobre et direct ; retrait des formulations marketing et superlatifs, interdiction stricte des chiffres ou benchmarks inventés.
- **`dopamine-changelog`** : conservé l'axe impact utilisateur (`Avant -> Après`, versions exactes, symptôme -> correctif) ; retrait des formulations promotionnelles et interdiction stricte d'inventer des gains de performance ou identifiants CVE non vérifiés.

---

## 2. Skills personnalisés internes (créés pour ce workspace)

| Skill | Fichier local | Portée | Langue cible | Rôle principal |
| :--- | :--- | :--- | :--- | :--- |
| `fact-checking` | `skills/fact-checking/SKILL.md` | `runtime` | Français / Anglais | Vérification stricte des faits, dates, chiffres et sources ; signalement explicite de tout élément non confirmé. |
| `technical-writing` | `skills/technical-writing/SKILL.md` | `dev` | Français / Anglais | Rédaction technique claire, directe, sans jargon inutile ni promesse invérifiable. |
| `code-review` | `skills/code-review/SKILL.md` | `dev` | Français | Revue sécurité, gestion d'erreurs, dépendances, tests et régressions. |
| `self-evaluation` | `skills/self-evaluation/SKILL.md` | `dev` | Français | Contrôle de conformité aux consignes et aux preuves indépendantes du style. |
| `linkedin-writing` | `skills/linkedin-writing/SKILL.md` | `dev` | Anglais | Posts techniques courts en anglais basés uniquement sur des faits et livrables réels, sans storytelling forcé. |
