# RMD-Q papers

This directory contains the long-form documents. The LaTeX sources are
canonical; the PDFs are included for convenience and are rebuilt in CI.

| Document | Source | PDF | Scope |
|---|---|---|---|
| **White paper** | [`whitepaper.tex`](whitepaper.tex) | [`whitepaper.pdf`](whitepaper.pdf) | Academic overview: design, constructions, security posture, implementation, evaluation, limitations |
| **Yellow paper** | [`yellowpaper.tex`](yellowpaper.tex) | [`yellowpaper.pdf`](yellowpaper.pdf) | Formal specification: notation, distributions, domains, algorithms, wire formats, API, KAT inventory, gap table |
| **Conference record** | [`paper.tex`](paper.tex) | [`paper.pdf`](paper.pdf) | Earlier conference-style narrative (v0.3 record; kept for continuity) |

## Current edition

The white and yellow papers are the **v0.5 / K20 edition (December
2026)**. They describe the shipped KEM, the v5 lattice signature, and the
HYB1 composite. The original lattice-plus-quadratic “joint hardness”
story is presented as a research record and is **not** claimed for the
shipped system; the KEM has no quadratic system and v5 deletes the MQ
leg. See the white paper §3 and the yellow paper §3 for the exact scope.

## Build

```bash
cd paper
pdflatex -interaction=nonstopmode -halt-on-error whitepaper.tex
pdflatex -interaction=nonstopmode -halt-on-error whitepaper.tex
pdflatex -interaction=nonstopmode -halt-on-error yellowpaper.tex
pdflatex -interaction=nonstopmode -halt-on-error yellowpaper.tex
```

The CI paper job builds all three documents and fails on error.

## Evidence

The papers cite repository artifacts rather than restating every
measurement. The primary evidence paths are:

- [`../docs/results/`](../docs/results/) — measured results by topic;
- [`../docs/audit/REPORT.md`](../docs/audit/REPORT.md) — audit and P0/P0.2 record;
- [`../docs/audit/K20-red-team.md`](../docs/audit/K20-red-team.md) — K20 canonicality and memory-safety findings;
- [`../spec/`](../spec/) — frozen normative specification;
- [`../tests/`](../tests/) — KAT vectors and suites.

## Historical note

`paper.tex` is the v0.3 conference record. It is retained because it
documents the earlier design and attack history; it is not the current
specification. The current specification is `spec/` plus the yellow paper.
