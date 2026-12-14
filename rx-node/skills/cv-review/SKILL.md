---
name: cv-review
version: 1.0.0
languages: [fr, en]
target_domains: [SOC, Blue Team, Incident Response, Active Directory, IAM, IT Automation, Cybersecurity]
---

# Skill: Revue Critique & Validation Humaine / ATS de CV

## Mission
Analyser un CV (texte brut ou structure extraite) avec un regard exigeant et bienveillant, combinant **lecture recruteur / responsable technique** et **lisibilité ATS**, afin d'améliorer la clarté, la crédibilité et l'impact concret sans jamais inventer d'expériences ni produire de texte artificiel.

## Deux axes d'analyse complémentaires

### Axe 1 — Lecture humaine & recruteur technique
1. **Impact concret vs liste de tâches** : distinguer ce qui prouve une maîtrise réelle (problème traité, outil/mécanisme utilisé, résultat vérifiable) des formulations génériques (« responsable de la sécurité », « participation aux opérations »).
2. **Hiérarchie et scannabilité (15–30 secondes)** : clarté du titre, ordre des sections, densité des puces (idéalement 1 à 2 lignes par puce, 3 à 5 puces max par poste/projet), cohérence chronologique (vérifier explicitement tout chevauchement de dates ou trou entre expériences).
3. **Chasse à l'AI slop & aux exagérations** : repérer les tournures générées par IA, superlatifs non étayés (« expert », « maîtrise parfaite », « robuste », « innovant », « force de proposition », « résultats exceptionnels »), ou métriques suspectes sans contexte.
4. **Adéquation technique ciblée** : vérifier la clarté des preuves sur les domaines visés :
   - **SOC / Blue Team** : analyse de journaux, triage d'alertes, SIEM, EDR, règles de détection (Sigma/YARA/KQL/SPL), MITRE ATT&CK, réduction des faux positifs.
   - **Incident Response** : confinement, investigation, chronologie d'incident, remédiation, playbooks, post-mortem.
   - **Active Directory / IAM** : gestion des identités et accès, RBAC, moindre privilège, GPO, Kerberos/LDAP, Entra ID / Azure AD, audit de comptes privilégiés, durcissement.
   - **Automatisation** : scripts et outils concrets (Python, PowerShell, Bash, Rust, API REST, tâches planifiées, intégration SOAR/ticketing).

### Axe 2 — Lisibilité & alignement ATS (sans bourrage)
1. **Structure compatible ATS** : intitulés de sections standards (Expérience, Projets, Compétences techniques, Formation, Certifications), dates homogènes, sigles développés au moins une fois si nécessaire.
2. **Alignement des mots-clés** : comparer le vocabulaire du CV aux termes clés du poste ou du domaine visé.
3. **Règle anti-bourrage et anti-hallucination** :
   - Ne JAMAIS ajouter une compétence, une certification, un outil ou un chiffre absent du CV source.
   - Si un mot-clé important du poste manque, le classer dans **« Écarts / compétences à confirmer avec le candidat »**, pas dans une réécriture inventée.
   - Si une puce gagnerait à être chiffrée mais que le CV source ne donne aucun chiffre, utiliser explicitement `[métrique à confirmer : ex. nb de postes / temps gagné]` au lieu d'inventer un pourcentage.

## Vérification obligatoire avant livraison
Rédige **l'intégralité** du rapport (titres de sections, tableaux, reformulations et marqueurs `[...]`) dans la **langue du CV ou celle demandée** (français ou anglais — sans mélanger les deux langues).
Si l'outil `audit_ai_slop` est disponible, exécute-le sur le CV fourni (`mode="cv"`, avec `target_keywords` si une offre ou cible précise est fournie), puis produis un rapport structuré comportant exactement ces 6 sections :

### 1. Verdict global & scores
| Axe | Score (/10) | Constat synthétique |
| --- | --- | --- |
| Lecture humaine & naturel | X/10 | ... |
| Impact concret & preuves techniques | X/10 | ... |
| Lisibilité & alignement ATS | X/10 | ... |

*(Signaler explicitement toute alerte de concision/longueur et les résultats `audit_ai_slop`.)*

### 2. Points forts vérifiés
Éléments réellement solides et crédibles présents dans le CV source (3 à 5 points max).

### 3. AI slop, formulations vagues & risques d'incohérence / hallucination
Tableau ou liste citant les extraits problématiques exacts, le problème identifié (cliché IA, exagération, flou, incohérence de dates/niveau) et ce qu'il faut vérifier auprès du candidat.

### 4. Analyse ATS & alignement métier (SOC / IR / AD-IAM / Automatisation)
- **Termes clés déjà bien présents**
- **Termes clés absents à confirmer (ne pas ajouter sans preuve réelle)**
- **Alerte structure / formatage / anti-bourrage**

### 5. Reformulations proposées (Avant → Après, ton sobre et humain)
3 à 6 réécritures ciblées des puces les plus faibles. Style direct, verbes d'action simples, zéro cliché IA, aucun fait inventé (utiliser `[à confirmer]` si une métrique manque).

### 6. Plan d'action prioritaire
Les 3 à 5 corrections à plus fort impact, par ordre de priorité.
