// Gabarit Lettre de motivation d'affaires soigné (identité visuelle harmonisée avec cv.typ)
// Compilation : typst compile --root <base_dir> --input data=<chemin_relatif_json> templates/lettre.typ output/Lettre_...pdf

#let data = json(sys.inputs.data)
#let lang = data.at("langue", default: "fr")

#let primary = rgb("#16324F")
#let secondary = rgb("#2A4B6C")
#let body_text = rgb("#1A202C")
#let muted = rgb("#4A5568")
#let rule_light = rgb("#CBD5E0")
#let accent_bg = rgb("#F4F7FA")

#set page(
  paper: "us-letter",
  margin: (top: 0.65in, bottom: 0.65in, left: 0.72in, right: 0.72in),
  numbering: none,
)

#set text(
  font: ("Segoe UI", "Calibri", "Arial", "Liberation Sans"),
  size: 10.2pt,
  fill: body_text,
  lang: lang,
)

#set par(leading: 0.7em, spacing: 0.85em, justify: false)

// --- En-tête harmonisé avec cv.typ ---
#block(
  width: 100%,
  inset: (left: 10pt, top: 7pt, bottom: 7pt, right: 4pt),
  stroke: (left: 3pt + primary),
  fill: accent_bg,
)[
  #text(size: 18.5pt, weight: "bold", fill: primary, tracking: 0.3pt)[#data.identite.nom]
  #v(0.15em)
  #text(size: 10.5pt, weight: "semibold", fill: secondary)[#data.identite.titre]
  #v(0.3em)
  #text(size: 8.8pt, fill: muted)[
    #data.identite.localisation
    #if data.identite.at("courriel", default: "") != "" [  •  #data.identite.courriel ]
    #if data.identite.at("telephone", default: "") != "" [  •  #data.identite.telephone ]
    #if data.identite.at("liens", default: "") != "" [  •  #data.identite.liens ]
  ]
]

#v(1.3em)

// --- Date et destinataire ---
#align(right)[
  #text(size: 9.8pt, fill: muted)[#data.date]
]

#v(0.6em)

#par(spacing: 0.25em, leading: 0.58em)[
  #text(weight: "bold", fill: body_text)[#data.destinataire] \
  #text(weight: "semibold", fill: primary)[#data.entreprise]
  #if data.at("lieu_entreprise", default: "") != "" [\ #text(fill: muted)[#data.lieu_entreprise]]
]

#v(1.1em)

// --- Objet mis en valeur ---
#block(
  width: 100%,
  inset: (top: 6pt, bottom: 6pt),
  stroke: (top: 0.6pt + rule_light, bottom: 0.6pt + rule_light),
)[
  #text(weight: "bold", fill: primary)[
    #if lang == "en" [Subject: ] else [Objet : ] #data.objet
  ]
]

#v(1em)

// --- Salutation ---
#data.salutation

#v(0.6em)

// --- Corps (3 paragraphes courts et percutants) ---
#for paragraphe in data.paragraphes [
  #par(spacing: 0.9em, leading: 0.72em)[#paragraphe]
]

#v(0.7em)

// --- Formule de politesse et signature ---
#data.formule_politesse

#v(1.4em)

#block(breakable: false)[
  #text(size: 11pt, weight: "bold", fill: primary)[#data.identite.nom]
  #if data.identite.at("telephone", default: "") != "" [\ #text(size: 9.2pt, fill: muted)[#data.identite.telephone]]
  #if data.identite.at("courriel", default: "") != "" [\ #text(size: 9.2pt, fill: muted)[#data.identite.courriel]]
]
