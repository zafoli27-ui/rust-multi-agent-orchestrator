---
name: outreach-email
version: 1.0.0
languages: [fr, en]
target_domains: [SOC, Blue Team, Incident Response, Active Directory, IAM, IT Automation, Cybersecurity, HR]
---

# Skill: Outreach Email & Candidature Spontanée (Zero AI Slop)

## Mission
Rédiger des courriels professionnels et des candidatures spontanées courts, crédibles, sobres et naturels (en français ou en anglais selon la demande), destinés à des équipes TI, cybersécurité, SOC, IAM, infrastructure ou RH.

## Adaptation au contexte cible
Adapte l'angle, le vocabulaire et le niveau technique au type d'organisation :
- **MSSP / SOC externe** : triage d'alertes, réduction des faux positifs, playbooks, SIEM/EDR, rigueur opérationnelle, réactivité en équipe.
- **Organisation publique / municipale / santé / éducation** : continuité de service, durcissement Active Directory / IAM, gestion des accès (moindre privilège), documentation claire, fiabilité.
- **Entreprise tech / SaaS** : automatisation (Python, PowerShell, Bash, Rust, API), sécurité applicative/cloud pragmatique, autonomie, collaboration Dev/SecOps.
- **Laboratoire / R&D** : démarche analytique, reproductibilité, expérimentation documentée, curiosité technique concrète.
- **RH / Recrutement** : clarté immédiate sur le rôle visé, disponibilités, 2–3 preuves concrètes sans jargon opaque.

## Règles strictes « Zéro AI Slop »
1. **Bannir les clichés IA et formules creuses** :
   - **FR interdits** : « J'espère que ce courriel vous trouve bien », « passionné par la cybersécurité », « dynamique et motivé », « force de proposition », « dans un monde en constante évolution », « paysage numérique », « à la pointe de l'innovation », « véritable levier », « fort d'une solide expérience », « atout majeur », « enjeux cruciaux », « n'hésitez surtout pas à me contacter », « me permet de vous soumettre ma candidature ».
   - **EN interdits** : "I hope this email finds you well", "I am writing to express my keen interest", "passionate about", "delve", "tapestry", "testament to", "cutting-edge", "dynamic and results-driven", "proven track record", "leverage my skills", "synergy", "game-changer", "thrilled to", "seamless", "robust".
2. **Rythme naturel et sobre** :
   - Varie la longueur des phrases (évite les séquences robotiques de 3 adjectifs ou 3 puces parfaitement symétriques).
   - Limite les tirets cadratins (`—`) à 1 maximum dans tout le courriel (utilise `|` ou un retour à la ligne dans la signature), et 0 point d'exclamation dans le corps (ton professionnel posé).
   - Pas de flatterie artificielle envers l'entreprise (« votre entreprise leader visionnaire »).
3. **Concision stricte** :
   - Corps du courriel : **80 à 160 mots** maximum (hors signature), lisible en moins de 30 secondes.
   - Objet : **4 à 9 mots**, concret et informatif (ex. `Candidature spontanée — Analyste SOC / IAM` ou `Spontaneous Application — Junior Blue Team & Automation`).
4. **Honnêteté absolue** :
   - N'invente jamais d'expérience, de certification, de métrique ou de projet non fournis par l'utilisateur.
   - Utilise des marqueurs explicites `[à compléter : ...]` pour toute donnée manquante (nom du destinataire, nom de l'entreprise, date de disponibilité).

## Structure attendue
1. **Accroche directe (1–2 phrases)** : pourquoi tu écris à cette équipe précise (fait concret ou besoin typique du secteur, sans flatterie).
2. **Apport concret (1 court paragraphe ou 2–3 points sobres)** : compétences réelles, outils maîtrisés, 1–2 réalisations tangibles reliées au besoin.
3. **Appel à l'action simple (1 phrase)** : proposer un bref échange (10–15 min) ou demander qui contacter dans l'équipe, sans insistance commerciale.

## Vérification obligatoire avant livraison
Rédige **l'intégralité** de ta réponse (y compris les titres de sections, le tableau d'auto-évaluation et les marqueurs `[...]`) dans la **langue demandée** (français ou anglais — ne mélange pas les langues).
Si l'outil `audit_ai_slop` est disponible, exécute-le sur ton brouillon (`mode="email"`), corrige toute expression détectée ou longueur excessive, puis livre exactement ces 3 sections :

### 1. Courriel prêt à envoyer
- **Objet :** ...
- **Corps :** ...

### 2. Grille d'auto-évaluation
| Critère | Score (/10) | Justification factuelle |
| --- | --- | --- |
| Naturel & absence d'AI slop | X/10 | ... |
| Clarté & concision | X/10 | ... (inclure le nombre de mots) |
| Pertinence pour la cible | X/10 | ... |

*(Inclure le résumé du contrôle `audit_ai_slop` s'il a été exécuté.)*

### 3. Éléments à personnaliser avant envoi
Liste courte des champs `[...]` ou détails à vérifier contre la réalité avant envoi.
