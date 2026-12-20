# Style Guide for Plugin Group and Topic Subpages

Subpages explain individual report groups, fix pages, guided setups, or reference tables under a plugin. Because those topics have genuinely different needs, one rigid outline does not fit all of them. Instead, every subpage shares one baseline and chooses from four named patterns.

Keep this guide outside `wiki/` (in `docs/`) so `gaudit-wiki-help` does not package it into user-facing Help. For shared writing, Glossary, and Markdown constraints, also follow [the plugin page style guide](wiki-plugin-style-guide.md).

## When to Create a Subpage, Naming, and Scope

- **Create one only when the topic is difficult**: There is no automatic requirement for every group on a plugin's page to have a wiki page. A group or topic gets its own subpage only when the underlying concept, mechanism, or trade-off is complex enough that the report's description, row text, and plugin overview cannot explain it clearly on their own.
- **Plugin-specific subpages** begin with the parent plugin's page name: `wiki/<Plugin-Page>-<Topic>.md` (for example, `Updates-Software-Sources.md` or `Backup-Secondary-Copies.md`). Every `<Plugin-Page>-...` page **must** be reachable by wiki links from `<Plugin-Page>.md`, or `gaudit-wiki-help` fails the build.
- **Shared kind-of-problem pages** used by multiple plugins never start with a plugin name (for example, `Automatic-Updates.md`, `A-Secret-Where-Others-Can-Fetch-It.md`, `Left-Behind.md`).
- **One generic problem per page**: Explain a group, rule category, or workflow rather than creating separate pages per individual program or finding instance. Named examples (such as Zoom, Discord, or NVIDIA CUDA) belong inside the relevant section.

## Common Baseline

Every group or topic subpage follows these rules regardless of pattern:

- **Opening context line**: On plugin-specific subpages, start directly with `Part of [[<Plugin>]].` (or `Part of [[<Display Name>|<Plugin-Page>]].`) as plain text before the first `##` heading. Add `See also [[...]].` on the same line only when paired closely with a companion page. Never use a `#` H1 heading.
- **Warn before irreversible steps**: State clearly what each step changes, what can be undone, and what cannot be undone (such as losing an `age` private key or deleting copies) **before** showing the step or command.
- **Do not rely on `#anchor` links**: `gaudit-wiki-help` strips `#fragment` jumps to plain text in the offline Help viewer. Refer to another part of the same page by section name in prose (for example, *see What helps you judge a package below*) rather than `[below](#...)`.
- **Same prose and syntax rules**: Follow American English, standalone context (establish `gAudit` before saying "the program"), plain definitions on first use, exact `wiki/Glossary.md` terminology, and the `gaudit-wiki-help` Markdown subset documented in [wiki-plugin-style-guide.md](wiki-plugin-style-guide.md).

## Choosing a Page Pattern

Pick the pattern that fits what the page explains:

### Pattern 1: Single Finding or Assessment Group

Use for a single report group, fix category, or verdict rule (for example `AppImage-Signatures.md`, `Cloud-Services-Mounted-at-Login.md`, `Flatpak-Who-Published-the-App.md`).

1. **`## The problem`** — One short paragraph explaining what is exposed, missing, or ambiguous, and what the page covers.
2. **`## What you can do`** — Actionable options in order from safest/easiest to fallback, what gAudit changes vs leaves alone, and when keeping the current setup is fine.
3. **`## How gAudit evaluates this`** *(or `## Why it works this way`)* — How the check reads the system, what separates **warning**, **recommendation**, **ok**, and **unknown**, and concrete edge cases. Prefer one of these two consistent headings rather than inventing per-page variants such as *Why rows are graded this way* or *How older copies are detected*.

### Pattern 2: Guided Setup or Recovery Workflow

Use for multi-step setup, terminal procedures, and restore instructions (for example `Backup-Secondary-Copies.md`, `Backup-Secondary-Copies-Kept-by-Root.md`, `Cloud-Services-Set-Up-With-rclone.md`).

1. **`## The problem`** — What threat or failure mode the setup addresses, and what stays outside its protection.
2. **`## What you can do`** — Use `###` subsections for prerequisites, setup steps, verification/status, recovery/restore, and switching off. Show exact commands in fenced code blocks with copy-safe placeholders.
3. **`## Why it works this way`** — Security boundaries, privilege separation, what the setup cannot stop, and storage/performance trade-offs.

### Pattern 3: Multi-Case Group Page

Use when a report group covers several distinct sub-cases or specific programs that do not warrant separate pages (for example `Updates-Packages-Without-a-Source.md`, `Updates-Programs-You-Update-Yourself.md`, `Updates-Software-Sources.md`).

1. **`## The problem`** *(or `## What <topic> is` / `are`)* — Explain the shared concept, how gAudit groups items, and the overall verdict rule (*warning* vs *recommendation*).
2. **`## <Subgroup or Case>`** *(one `##` section per case)* — Keep the same internal rhythm in every section: what the case is, named examples if helpful, and what the user can do (`*What you can do:*` or a closing action paragraph).
3. **Optional shared decision criteria (`## What helps you judge ...`)** — Summarize facts shown on each row that help the user decide without guessing. Leave general bug-reporting instructions on `Home.md` rather than repeating them on subpages.

### Pattern 4: Reference Catalog or Table

Use only for factual lookup tables (for example `Cloud-Services-Known.md`).

1. **Opening note** — State clearly what the table covers, that the list is not exhaustive, that gAudit recommends none of the entries, and when primary documentation was last checked (`Checked YYYY-MM-DD.`).
2. **`## What the columns mean`** — Bullet list defining each column concisely.
3. **`## The <items>`** — Clean pipe table (`| ... |`) using consistent short values (`yes`, `no`, `not documented`, `not checked`).
4. **Optional background and `## Sources`** — Explain recurring acronyms (such as laws or standards) and list primary documentation URLs only (never news articles).

## Wiring Checklist

When adding a new group or topic subpage:

1. Link `<Plugin-Page>-<Topic>.md` from `<Plugin-Page>.md` (required by `gaudit-wiki-help`).
2. Add the page to `wiki/_Sidebar.md` (indented under the parent plugin for `<Plugin-Page>-...`, or under *Kinds of problem* for shared pages), and to `wiki/Home.md` if it is a shared page or top-level subtopic.
3. Connect *Read more* links from the plugin where applicable: `(section ... (more "<Page>"))` in `rules/report.scm` or `gaudit_fix_page_set_more` in C fix pages.
4. Build and run `ctest` so `gaudit-wiki-help` validates all links and reachability.
