// Gabarit Lettre de motivation ATS-friendly (même identité visuelle que cv.typ)
// Compilation : typst compile --root <base_dir> --input data=<chemin_relatif_json> templates/lettre.typ output/Lettre_...pdf

#let data = json(sys.inputs.data)
#let lang = data.at("langue", default: "fr")

#let accent = rgb("#1B365D")
#let muted = rgb("#4A5568")
#let rule_color = rgb("#CBD5E0")

#set page(
  paper: "us-letter",
  margin: (top: 0.7in, bottom: 0.7in, left: 0.75in, right: 0.75in),
  numbering: none,
)

#set text(
  font: ("Calibri", "Segoe UI", "Arial", "Liberation Sans"),
  size: 10.5pt,
  fill: rgb("#1A202C"),
  lang: lang,
)

#set par(leading: 0.65em, justify: false)

// --- En-tête (identique au CV) ---
#align(left)[
  #text(size: 19pt, weight: "bold", fill: accent)[#data.identite.nom]
  #v(0.15em)
  #text(size: 11pt, weight: "semibold", fill: rgb("#2D3748"))[#data.identite.titre]
  #v(0.25em)
  #text(size: 9.2pt, fill: muted)[
    #data.identite.localisation
    #if data.identite.at("courriel", default: "") != "" [ | #data.identite.courriel ]
    #if data.identite.at("telephone", default: "") != "" [ | #data.identite.telephone ]
    #if data.identite.at("liens", default: "") != "" [ | #data.identite.liens ]
  ]
  #v(0.4em)
  #line(length: 100%, stroke: 1pt + rule_color)
]

#v(1.1em)

// --- Date et destinataire ---
#align(right)[
  #text(fill: muted)[#data.date]
]

#v(0.6em)

#par(spacing: 0.25em)[
  *#data.destinataire* \
  #data.entreprise
  #if data.at("lieu_entreprise", default: "") != "" [\ #data.lieu_entreprise]
]

#v(1em)

// --- Objet ---
#text(weight: "bold", fill: accent)[
  #if lang == "en" [Subject: ] else [Objet : ] #data.objet
]

#v(1em)

// --- Salutation ---
#data.salutation

#v(0.8em)

// --- Corps (3 paragraphes courts et percutants) ---
#for paragraphe in data.paragraphes [
  #par(spacing: 0.9em)[#paragraphe]
]

#v(0.8em)

// --- Formule de politesse et signature ---
#data.formule_politesse

#v(1.2em)

#text(weight: "bold", fill: accent)[#data.identite.nom]
#if data.identite.at("telephone", default: "") != "" [\ #text(size: 9.5pt, fill: muted)[#data.identite.telephone]]
#if data.identite.at("courriel", default: "") != "" [\ #text(size: 9.5pt, fill: muted)[#data.identite.courriel]]
