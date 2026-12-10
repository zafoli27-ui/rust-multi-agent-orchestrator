---
name: dopamine-readme
scope: dev
origin: https://github.com/AnnenkovLabs/dopamine-talk (commit 28cfe2c96b8d69340adb4bbe8839f5f0369850ae)
license: MIT (Copyright (c) 2026 AnnenkovLabs)
---

# Dopamine README (adapted for factual English technical READMEs)

Priority: dev-only documentation skill. Never injected into runtime bot prompts. Subordinated to security, user instructions, and factual accuracy.

## Rules for `README.md`
- **Language:** Write `README.md` in clear, direct English.
- **Scannable hierarchy:** Put what the system does, its real architecture, and its security model up front so a reader understands the project within seconds.
- **Concrete mechanics over vague claims:** Explain what each component actually does on the host machine and how data/control flows, rather than listing empty adjectives.
- **Strict factual honesty:** Document only implemented, verified behavior. Never invent benchmarks, speedups, superlatives ("game-changing", "unforgettable"), or planned features presented as shipped.
- **Clean quick start:** Show exact prerequisites, configuration steps (`.env.example`, portable templates), build/test commands, and known limitations clearly.
- **No private data:** Never expose personal identifiers, local paths tied to one user, tokens, or private context files.
