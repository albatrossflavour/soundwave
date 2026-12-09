# Roadmap

Each row is one file named by its number (`R1.md`), in `open/` while it's live and `archive/` once it's closed. A row says what's wrong today, what was decided and why, what's built, what's left, and the bar for calling it done.

## Adding a row

Take the next number after the highest in `open/` and `archive/`, and copy the frontmatter from an existing row:

```yaml
---
number: R1
status: open
area: "Enrichment"
filed: 2026-11-23
---
```

Three more keys are used when they apply: `blocked_on` (what a blocked row is waiting on), `origin` (the row in another project's roadmap this one came from), and `done` (the date it closed).

`status` is `open`, `blocked`, or `done`.

`area` is one of Cassettes, Enrichment, Pushes, Metrics, Puppet, or Docs and release.

When a row comes from another project's roadmap, the other roadmap keeps whatever part of the work is still its own.

The title is the `# R1: ...` heading under the frontmatter, and it's the outcome in one line. The last line of the body starts `Done when:` and has to be something shown on the lab PE estate, because a green suite on its own doesn't close a row.

A question only the maintainer can answer goes under a `## DECISION POINT:` heading with the options. When it's answered, the answer and the date go in the same place.

## Closing a row

Set `status: done`, add `done` with the date, cut the row down to what was filed and why, what was decided, what shipped (with commits), and how it was checked, then move it to `archive/`.

## Commits and comments

A commit that belongs to a row names it at the end of the subject, as `(R1)`. Comments in the code say why and cite the row, and the history stays in the row.
