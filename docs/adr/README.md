# Architecture Decision Records

Decisions that shaped fastproot live here as ADRs. The map and links to the
canonical summaries are in [`docs/README.md`](../README.md) and
[`ARCHITECTURE.md` §8](../../ARCHITECTURE.md#8-решения-и-качество); this file
defines the process, not a second list.

## When to write one

Write an ADR when a change is architectural: it alters an external contract
(CLI, `FpConfig` ABI, launcher/loader boundary), a security or fail-closed
policy, a cross-cutting runtime mechanism, or a choice that would be expensive
to reverse. Ordinary bug fixes and local refactors do not need one.

## Numbering and filenames

- Four-digit zero-padded sequence starting at `0001`: `NNNN-short-slug.md`.
- The next number is the highest existing number plus one;
  `scripts/docs-check.sh` rejects gaps and malformed names.
- Never reuse, renumber, or delete an ADR. A changed decision gets a new ADR
  that supersedes the old one.

## Status

Use one of:

- `Proposed` — under discussion.
- `Accepted` — in force.
- `Superseded by NNNN` — replaced; keep the file and link the successor.
- `Deprecated` — no longer applies, with no successor.
- `Rejected` — considered and declined; keep it to record why.

The header carries `- **Status:** ...` and `- **Date:** YYYY-MM-DD`.

## Superseding

Add `Supersedes: NNNN` to the new ADR and change the old ADR's status to
`Superseded by NNNN`. Both files stay. Do not copy prose; the successor links
the old one.

## Template

Copy [`TEMPLATE.md`](TEMPLATE.md) and fill it in. Keep the sections named
exactly `Context`, `Decision`, `Consequences`; the checker enforces them.

## Check

`make docs-check` (or `bash scripts/docs-check.sh`) validates numbering,
required sections, `Status:`, and local links.
