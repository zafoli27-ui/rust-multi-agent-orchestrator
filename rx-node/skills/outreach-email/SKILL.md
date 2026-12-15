---
name: outreach-email
version: 1.1.0
languages: [fr, en]
target_domains: [SOC, Blue Team, Incident Response, Active Directory, IAM, IT Automation, Cybersecurity, HR]
---

# Skill: Outreach Email & Candidature Spontanée (Zéro AI Slop)

## Mission
Rédiger des courriels professionnels et candidatures spontanées courts, crédibles et directs (FR ou EN), pour des équipes SOC, cybersécurité, IAM, TI ou RH.

## Règles impératives de structure et de conformité
1. **Présentation directe du candidat en premier** : ouvre directement sur qui est le candidat (nom, fin de parcours, poste visé, compétences et réalisations concrètes). **Ne commence jamais par décrire, analyser ou flatter l'entreprise.**
2. **Personnalisation post LinkedIn** : si la cible vient d'une publication LinkedIn publique, salue avec `recruiter_name` (si fourni, sinon salutation sobre) et fais une référence naturelle et précise au post sans inventer de détails.
3. **CV déjà en pièce jointe** : mentionne naturellement que le CV est déjà joint au courriel. **Interdiction stricte** d'écrire « je peux vous envoyer mon CV », « je peux vous transmettre mon CV », « mon CV sur demande », « I can send my résumé / CV » ou « happy to send my resume ».
4. **Clôture orientée réponse par courriel** : termine par une invitation simple à répondre par courriel (sans pousser pour un appel téléphonique).
5. **Zéro numéro de téléphone** : aucun numéro de téléphone ni dans le corps ni dans la signature (contact exclusivement par courriel).
6. **Ancrage géographique** : ancrer explicitement la disponibilité sur **Montréal / Québec / Canada (remote / télétravail)**.

## Règles strictes « Zéro AI Slop » & Format
- **Longueur** : corps de **85 à 175 mots** (hors signature) ; objet de **4 à 9 mots** concret.
- **Ponctuation** : `0` point d'exclamation (`!`), maximum `1` tiret cadratin (`—`) dans tout le courriel.
- **Clichés bannis (FR)** : « j'espère que ce courriel vous trouve bien », « passionné par la cybersécurité », « dynamique et motivé », « force de proposition », « monde en constante évolution », « paysage numérique », « à la pointe de l'innovation », « véritable levier », « fort d'une solide expérience », « atout majeur », « enjeux cruciaux », « n'hésitez surtout pas à me contacter », « me permet de vous soumettre ».
- **Clichés bannis (EN)** : "hope this email finds you well", "express my keen interest", "passionate about", "delve", "tapestry", "testament to", "cutting-edge", "results-driven", "proven track record", "leverage my skills", "synergy", "game-changer", "thrilled to", "seamless", "robust".
- **Honnêteté** : n'invente jamais d'expérience, de métrique ou de certification ; zéro placeholder (`[...]`, `TODO`) dans un envoi final (ou `[à compléter : ...]` en mode brouillon interactif).

## Vérification obligatoire avant livraison (`qwen-web`)
Rédige l'intégralité de la réponse dans la langue demandée. Si `audit_ai_slop` est disponible, exécute-le sur le brouillon (`mode="email"`), corrige toute alerte, puis livre :
1. **Courriel prêt à envoyer** (`Objet` + `Corps`)
2. **Grille d'auto-évaluation** (`Naturel /10`, `Clarté /10`, `Pertinence /10`)
3. **Éléments à personnaliser** (si applicable)
