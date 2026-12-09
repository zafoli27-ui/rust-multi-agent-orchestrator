---
name: self-evaluation
scope: dev
origin: custom
license: repository-local
---

# Self-Evaluation

Priorité : skill de développement uniquement (jamais injecté dans les bots en production).

## Protocole de vérification avant livraison
1. **Conformité aux consignes :** relire chaque exigence demandée par l'utilisateur et vérifier point par point que rien n'a été omis ni modifié hors périmètre.
2. **Preuves indépendantes du style :**
   - Une réponse bien rédigée ne prouve rien sans commande exécutée et vérifiée (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `git status`, `git diff`).
   - Citer uniquement des résultats réellement observés dans la session courante.
3. **Exactitude factuelle :**
   - Vérifier les noms de fichiers, identifiants, hashes de commit, licences et sorties de tests.
   - Signaler explicitement toute limite, hypothèse ou vérification non exécutée.
4. **Hygiène OpSec & Git :**
   - Confirmer qu'aucun fichier privé (`.env`, `profil.md`, `cv_master.json`, `.db`, PDF) n'est suivi ou stagé.
