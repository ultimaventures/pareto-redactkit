# Contributing

## Commit messages are the project's public activity feed

The status dashboard is generated from this repo's commit log, so commit
**subjects** are written for an audience:

- Start with a type prefix: `feat:`, `fix:`, `docs:`, `adr:`, `test:`,
  `refactor:`, `chore:`, `build:`, `ci:` — e.g. `feat: near-miss flag for
  routing numbers`.
- Keep the subject short and self-contained; put detail in the body.
- If the commit completes a plan step, cite its ID: `feat: last-four masking
  profile (ns-2)`. The dashboard counts a step as done when a commit cites
  its ID (or when its box is ticked in `PLAN.md`) — no separate update
  needed.
- A decision lands as an ADR file in `adr/` with an `adr:` commit, and
  the decided item is removed from `PLAN.md`'s open-decisions list in the
  same commit.

## The gate

Two tiers of automated checks run on every PR/push:

- **Hard failures** (block merge): secret formats (gitleaks) in CI.
  Blocked personal patterns (instance data such as real account names,
  personal email addresses, machine paths) are checked by the local
  pre-push hook only — the private pattern list never leaves the
  maintainer's machine, so that tier cannot run in CI.
  Public history cannot be unpublished, so these are strict. If you hit a
  false positive, say so in the PR; allowlisting is a maintainer decision
  with a one-line reason recorded.
- **Warnings** (never block): a subject without a type prefix, or a
  change that cites no plan step — reminders that list the currently open
  steps so you can check in five seconds whether one applies.

Personal configuration is git-ignored by design: repos ship example
templates (e.g. `deny-list.txt` ships synthetic examples only), and real config files
never leave your machine.

## Local pre-push

Install it by running `repo-kit init` from the Pareto Easy Repo Kit repo.
The hook runs the local checks — plus gitleaks, if installed — before anything leaves
your machine. Point it at your private pattern list (never committed):

    export GATE_PATTERNS_FILE=/path/to/your/local/patterns-relaxed.txt
