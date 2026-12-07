// Gabarit CV ATS-friendly (1 colonne, sobre et moderne, 1 à 2 pages max)
// Compilation : typst compile --root <base_dir> --input data=<chemin_relatif_json> templates/cv.typ output/CV_...pdf

#let data = json(sys.inputs.data)
#let lang = data.at("langue", default: "fr")

#let labels = if lang == "en" {
  (
    summary: "PROFESSIONAL SUMMARY",
    skills: "TECHNICAL SKILLS",
    experience: "PROFESSIONAL EXPERIENCE",
    education: "EDUCATION",
    projects: "RELEVANT PROJECTS",
    certifications: "CERTIFICATIONS & ADDITIONAL INFO",
  )
} else {
  (
    summary: "RÉSUMÉ PROFESSIONNEL",
    skills: "COMPÉTENCES TECHNIQUES",
    experience: "EXPÉRIENCE PROFESSIONNELLE",
    education: "FORMATION",
    projects: "PROJETS PERTINENTS",
    certifications: "CERTIFICATIONS ET INFORMATIONS COMPLÉMENTAIRES",
  )
}

#let accent = rgb("#1B365D")
#let muted = rgb("#4A5568")
#let rule_color = rgb("#CBD5E0")

#set page(
  paper: "us-letter",
  margin: (top: 0.55in, bottom: 0.55in, left: 0.6in, right: 0.6in),
  numbering: none,
)

#set text(
  font: ("Calibri", "Segoe UI", "Arial", "Liberation Sans"),
  size: 9.8pt,
  fill: rgb("#1A202C"),
  lang: lang,
)

#set par(leading: 0.58em, justify: false)

#let section_header(title) = {
  v(0.7em)
  text(size: 10.5pt, weight: "bold", fill: accent, tracking: 0.4pt)[#title]
  v(-0.45em)
  line(length: 100%, stroke: 0.8pt + rule_color)
  v(0.35em)
}

// --- En-tête ---
#align(left)[
  #text(size: 19pt, weight: "bold", fill: accent)[#data.identite.nom]
  #v(0.15em)
  #text(size: 11pt, weight: "semibold", fill: rgb("#2D3748"))[#data.identite.titre]
  #v(0.25em)
  #text(size: 9pt, fill: muted)[
    #data.identite.localisation
    #if data.identite.at("courriel", default: "") != "" [ | #data.identite.courriel ]
    #if data.identite.at("telephone", default: "") != "" [ | #data.identite.telephone ]
    #if data.identite.at("liens", default: "") != "" [ | #data.identite.liens ]
  ]
]

// --- Résumé professionnel ---
#if data.at("resume", default: "") != "" [
  #section_header(labels.summary)
  #data.resume
]

// --- Compétences techniques (1 colonne, sans tableau complexe pour compatibilité ATS) ---
#if data.at("competences", default: ()).len() > 0 [
  #section_header(labels.skills)
  #for cat in data.competences [
    #par(spacing: 0.35em)[
      *#cat.domaine :* #cat.elements.join(", ")
    ]
  ]
]

// --- Expérience professionnelle ---
#if data.at("experiences", default: ()).len() > 0 [
  #section_header(labels.experience)
  #for exp in data.experiences [
    #par(spacing: 0.2em)[
      #text(weight: "bold", size: 10pt)[#exp.poste] — #text(weight: "semibold", fill: accent)[#exp.entreprise]
      #h(1fr)
      #text(size: 9pt, fill: muted)[#exp.dates #if exp.at("lieu", default: "") != "" [ · #exp.lieu ]]
    ]
    #for puce in exp.puces [
      #par(hanging-indent: 1em, spacing: 0.25em)[• #puce]
    ]
    #v(0.45em)
  ]
]

// --- Formation ---
#if data.at("formations", default: ()).len() > 0 [
  #section_header(labels.education)
  #for form in data.formations [
    #par(spacing: 0.2em)[
      #text(weight: "bold")[#form.diplome] — #form.etablissement
      #h(1fr)
      #text(size: 9pt, fill: muted)[#form.dates]
    ]
    #if form.at("details", default: "") != "" [
      #par(spacing: 0.3em)[#text(size: 9.2pt, fill: muted)[#form.details]]
    ]
  ]
]

// --- Projets pertinents ---
#if data.at("projets", default: ()).len() > 0 [
  #section_header(labels.projects)
  #for proj in data.projets [
    #par(spacing: 0.2em)[*#proj.nom*]
    #for puce in proj.puces [
      #par(hanging-indent: 1em, spacing: 0.22em)[• #puce]
    ]
    #v(0.3em)
  ]
]

// --- Certifications & informations complémentaires ---
#if data.at("informations", default: ()).len() > 0 [
  #section_header(labels.certifications)
  #for info in data.informations [
    #par(hanging-indent: 1em, spacing: 0.25em)[• #info]
  ]
]
