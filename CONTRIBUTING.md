# Contributing

## First step: reproduce the build

```sh
bash run_all.sh          # ends in ALL_OK, or names the failing stage
```

Container alternative (pinned base image, same command inside):

```sh
docker build -t rmdq-verify .
docker run --rm rmdq-verify
```

Requirements: a C toolchain (GCC or Clang; `-Werror` strict builds are part
of the gate), `make`, Python 3 (3.12+ tested), and
`pip install -r requirements.txt` for the analysis extras. The Cortex-M4
cross-check needs `arm-none-eabi-gcc` (Debian/Ubuntu package
`gcc-arm-none-eabi`); without it, run the C and Python stages individually
(`make -C c test`, `make -C c test768`, `make -C c test1024`, ...).

## Evidence rules

- Every number in `README.md`, `docs/`, and `paper/` must name the artifact
  that produces it (script, command, log). CI runs the same `run_all.sh` on
  every push.
- Byte-exactness is a hard invariant: the C and Python implementations must
  agree on every known-answer test. Changing a wire format, sampler, or
  constant requires regenerating all KATs (stage one of `run_all.sh`) and
  updating `tests/kat_meta` expectations, `docs/`, and, if affected,
  `paper/`.
- Constant-time behavior is measured (`make -C c ct-test`,
  `make -C c timing-smoke`) and reviewed by hand for any new code on a CT
  path.
- Parameters are frozen: `spec/03-parameters.md` and
  `docs/08-params-freeze.md` document the derivation. New sets are
  proposals until the full cycle (KATs, failure analysis, estimates, docs)
  lands.

## Code style

- C: strict C90; no `malloc` and no floating point in the crypto core; new
  code must pass `make -C c strict` and `make -C c analyze`, plus the
  static and dynamic gates in `run_all.sh`.
- Python: the reference is optimized for auditability, not speed; keep
  modules self-contained and byte-exact against the C implementation.
- Papers: build with `pdflatex` twice inside `paper/`; keep the frozen
  register (no internal milestone codes in the papers — those belong in
  `docs/`).

## Reporting breaks

Use the "Break attempt" issue template for attacks on the conjecture or on
the implementation. Vulnerabilities of the code or artifacts themselves go
through private disclosure first — see `SECURITY.md`.

## Pull requests

- Keep commits scoped, with messages in the repository's style (a work
  round that lands a fully verified stage is named as such).
- `run_all.sh` must be green before a PR is considered ready; include the
  final `ALL_OK` line in the PR description.

## Releasing

1. All CI jobs (`verify`, `clang`, `sanitize`, `papers`,
   `portable-32bit`) must be green **on the exact commit to release**.
   Never tag ahead of a green run: v0.3.1 was tagged before its workflow
   existed and needed two fix rounds (K11.6/K11.7) afterward.
2. Update `CHANGELOG.md`; if numbers moved, update `README.md` and the
   affected papers, and rebuild the PDFs (`pdflatex` twice in `paper/`).
3. Bump the version in `CITATION.cff` (and `.zenodo.json` before the
   first published Zenodo record).
4. `git tag -a vX.Y.Z -m "..."` on the verified commit, then push the tag.
5. Create the GitHub release; attach the three paper PDFs and the KAT
   bundle zip, and record their SHA-256 sums.
6. Zenodo mints the DOI from the tag once the repository integration is
   enabled (owner action); then wire the DOI into `CITATION.cff` and
   `README.md`.
7. Post the paper revision to ePrint per the checklist in
   `docs/13-submission.md`.
