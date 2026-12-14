// Gabarit CV ATS-friendly soigné (1 colonne, hiérarchie visuelle moderne, 1 à 2 pages max)
// Compilation : typst compile --root <base_dir> --input data=<chemin_relatif_json> templates/cv.typ output/CV_...pdf

#let data = json(sys.inputs.data)
#let lang = data.at("langue", default: "fr")

#let labels = if lang == "en" {
  (
    summary: "PROFESSIONAL SUMMARY",
    skills: "TECHNICAL SKILLS",
    experience: "PROFESSIONAL EXPERIENCE",
    education: "EDUCATION",
    projects: "RELEVANT CYBERSECURITY & IT PROJECTS",
    certifications: "CERTIFICATIONS & ADDITIONAL INFORMATION",
  )
} else {
  (
    summary: "RÉSUMÉ PROFESSIONNEL",
    skills: "COMPÉTENCES TECHNIQUES",
    experience: "EXPÉRIENCE PROFESSIONNELLE",
    education: "FORMATION",
    projects: "PROJETS PERTINENTS EN CYBERSÉCURITÉ ET TI",
    certifications: "CERTIFICATIONS ET INFORMATIONS COMPLÉMENTAIRES",
  )
}

#let primary = rgb("#16324F")
#let secondary = rgb("#2A4B6C")
#let body_text = rgb("#1A202C")
#let muted = rgb("#4A5568")
#let rule_light = rgb("#CBD5E0")
#let accent_bg = rgb("#F4F7FA")

#set page(
  paper: "us-letter",
  margin: (top: 0.5in, bottom: 0.5in, left: 0.58in, right: 0.58in),
  footer: context {
    if counter(page).final().first() > 1 [
      #align(right)[
        #text(size: 8pt, fill: muted)[#counter(page).display("1 / 1", both: true)]
      ]
    ]
  },
)

#set text(
  font: ("Segoe UI", "Calibri", "Arial", "Liberation Sans"),
  size: 9.5pt,
  fill: body_text,
  lang: lang,
)

#set par(leading: 0.6em, spacing: 0.45em, justify: false)

#let section_header(title) = {
  v(0.75em)
  block(breakable: false, sticky: true, width: 100%)[
    #text(size: 10pt, weight: "bold", fill: primary, tracking: 0.6pt)[#title]
    #v(-0.45em)
    #line(length: 100%, stroke: 0.9pt + primary)
  ]
  v(0.35em)
}

// --- En-tête structuré ---
#block(
  width: 100%,
  inset: (left: 10pt, top: 6pt, bottom: 6pt, right: 4pt),
  stroke: (left: 3pt + primary),
  fill: accent_bg,
)[
  #text(size: 18.5pt, weight: "bold", fill: primary, tracking: 0.3pt)[#data.identite.nom]
  #v(0.15em)
  #text(size: 10.5pt, weight: "semibold", fill: secondary)[#data.identite.titre]
  #v(0.3em)
  #text(size: 8.8pt, fill: muted)[
    #data.identite.localisation
    #if data.identite.at("courriel", default: "") != "" [  |  #data.identite.courriel ]
    #if data.identite.at("telephone", default: "") != "" [  |  #data.identite.telephone ]
    #if data.identite.at("liens", default: "") != "" [  |  #data.identite.liens ]
  ]
]

// --- Résumé professionnel ---
#if data.at("resume", default: "") != "" [
  #section_header(labels.summary)
  #par(leading: 0.62em)[#data.resume]
]

// --- Compétences techniques (1 colonne ATS-friendly) ---
#if data.at("competences", default: ()).len() > 0 [
  #section_header(labels.skills)
  #for cat in data.competences [
    #let clean_elements = cat.elements.map(e => e.trim()).filter(e => e != "")
    #if clean_elements.len() > 0 [
      #par(spacing: 0.32em, leading: 0.56em)[
        #text(weight: "bold", fill: secondary)[#cat.domaine :] #clean_elements.join(", ")
      ]
    ]
  ]
]

// --- Expérience professionnelle ---
#if data.at("experiences", default: ()).len() > 0 [
  #section_header(labels.experience)
  #for exp in data.experiences [
    #block(breakable: false, width: 100%)[
      #par(spacing: 0.22em)[
        #text(weight: "bold", size: 9.8pt, fill: body_text)[#exp.poste]
        #text(fill: muted)[  |  ]
        #text(weight: "semibold", fill: primary)[#exp.entreprise]
        #h(1fr)
        #text(size: 8.8pt, weight: "medium", fill: muted)[
          #exp.dates #if exp.at("lieu", default: "") != "" [ | #exp.lieu ]
        ]
      ]
      #v(0.1em)
      #for puce in exp.puces [
        #par(hanging-indent: 1em, spacing: 0.24em, leading: 0.56em)[
          #text(fill: primary)[▪] #puce
        ]
      ]
    ]
    #v(0.45em)
  ]
]

// --- Formation ---
#if data.at("formations", default: ()).len() > 0 [
  #section_header(labels.education)
  #for form in data.formations [
    #block(breakable: false, width: 100%)[
      #par(spacing: 0.18em)[
        #text(weight: "bold", fill: body_text)[#form.diplome]
        #text(fill: muted)[ — ]
        #text(weight: "medium", fill: primary)[#form.etablissement]
        #h(1fr)
        #text(size: 8.8pt, fill: muted)[#form.dates]
      ]
      #if form.at("details", default: "") != "" [
        #par(spacing: 0.3em)[#text(size: 9pt, fill: muted)[#form.details]]
      ]
    ]
    #v(0.25em)
  ]
]

// --- Projets pertinents ---
#if data.at("projets", default: ()).len() > 0 [
  #section_header(labels.projects)
  #for proj in data.projets [
    #block(breakable: false, width: 100%)[
      #par(spacing: 0.18em)[#text(weight: "bold", fill: secondary)[#proj.nom]]
      #for puce in proj.puces [
        #par(hanging-indent: 1em, spacing: 0.22em, leading: 0.55em)[
          #text(fill: primary)[▪] #puce
        ]
      ]
    ]
    #v(0.3em)
  ]
]

// --- Certifications & informations complémentaires ---
#if data.at("informations", default: ()).len() > 0 [
  #section_header(labels.certifications)
  #for info in data.informations [
    #par(hanging-indent: 1em, spacing: 0.24em)[#text(fill: primary)[▪] #info]
  ]
]
