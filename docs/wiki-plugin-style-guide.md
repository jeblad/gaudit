# Style Guide for Plugin Wiki Pages

Each built-in plugin in gAudit has a wiki page that also compiles into the offline Help shipped with the app. Keep this guide outside `wiki/` (in `docs/`) because `gaudit-wiki-help` treats every `wiki/*.md` file whose name does not start with `_` or `.` as user-facing Help content. For subpages under a plugin (individual report groups, setups, or reference tables), see [the group and topic subpage style guide](wiki-group-style-guide.md).

## File Naming and Placement

- Place plugin pages in `wiki/<Page-Name>.md`, matching the `.wiki` field in `src/plugins/<plugin>/plugin.c`.
- Use only ASCII letters, digits, and hyphens (`[A-Za-z0-9-]+`), at most 80 characters, with no leading hyphen. `gaudit-wiki-help` turns hyphens into spaces for the Help page title (for example, `Remote-Access.md` becomes *Remote Access*).
- Name any topic subpages `<Page-Name>-<Topic>.md` and link every subpage from `<Page-Name>.md`. `gaudit-wiki-help` fails the build if a `<Page-Name>-...` page cannot be reached from `<Page-Name>`.

## Standard Page Structure

Start directly with `##` (do not write a top-level `#` heading; the app renders the page title from the filename). Follow this order:

1. **`## What <Plugin> checks`**
   - One short paragraph stating what the plugin checks, how it runs (as your user at *Quick*, or with administrator rights at *Thorough* where applicable), and what it only reads versus what it offers to change or never touches.
2. **`## The problem it addresses`**
   - One short paragraph explaining the security risk in plain everyday terms, why it arises in normal use, and how gAudit frames it: who can reach what, stated as facts rather than threat scores, leaving choices that depend on the user's setup to the user.
3. **Optional `## How ... works` or topic sections** *(only when needed)*
   - Add one or two focused sections if the user needs brief background to read the report (for example, how a mechanism works, what counts as *ok* vs *warning* vs *recommendation*, or what lies outside the computer such as router settings).
   - Keep subsections short and tie them directly to what gAudit actually checks and shows.
4. **`## What the report covers`**
   - Bullet list (`- **Group title**: ...`) matching the exact report group titles from the plugin's `rules/report.scm`.
   - Note which groups or deeper checks require the *Thorough* report level, and link any shared class pages (such as `[[A Secret Where Others Can Fetch It|A-Secret-Where-Others-Can-Fetch-It]]`) or plugin subpages.

## Language, Tone, and Terminology

- **American English** everywhere (`color`, `behavior`, `center`, `catalog`, `license`, `recognize`, `synchronize`, `canceled`, `gray`, `judgment`, `defense`).
- **Standalone context on every page**: A reader often arrives straight from a plugin's *Read more* link without visiting `Home` first. Establish the subject explicitly (`gAudit`, or the plugin's name) before referring to "the program" or "it".
- **Define technical terms where introduced**: Explain words like *public key*, *port*, *sandbox*, *tunnel*, or *symlink* in plain words the first time they appear on a page, or link them to `Glossary#<term-key>` without scattering bold or italics through running prose.
- **Direct, calm prose**: Write short active sentences for an ordinary user without special technical skills. Avoid bureaucratic or over-formal phrasing, do not invent threat levels, and never advise deleting user files when moving a file or switching off a service is what protects them.
- **Sparing emphasis**: Reserve bold for bullet-list lead-ins (`- **Term**: ...`) and keep ordinary running prose plain. Do not start prose paragraphs with bold labels (`**About the language.** ...`) as stand-ins for headings; use proper `###` subheadings or plain sentences instead. Prefer quotation marks (`"..."`) over italics for UI labels, button text, and report levels, and prefer periods over unnecessary colons or em-dashes between full clauses.
- **Glossary consistency**: Use terms in the exact sense defined in `wiki/Glossary.md` (*sidebar*, *header bar*, *report*, *report level*, *administrator rights*, *ok*, *warning*, *recommendation*, *unknown*, *not supported*, *plugged in*, *key*, *security key*, *software source*, *runtime*, *synced folder*, *mounted folder*, *private disk*, *shareable disk*, *display name*, *Help*, *playpen*).
- **Inline glossary popovers**: Link difficult terms to `Glossary#<term-key>` (for example `[[security key|Glossary#security-key]]`). In-app Help colors them like links with a colored dotted underline and shows only that term's extract in a popover (after a short hover delay, or immediately on click), with a link to `Glossary` in the footer rather than forcing users to navigate the Glossary page mid-article.
- **Report levels, not "Simplified report"**: Refer to the *Quick* and *Thorough* **report levels** in the header bar; do not refer to a "Simplified report".

## Markdown Subset for `gaudit-wiki-help`

`src/help/wiki-help.c` converts wiki pages into S-expressions for the built-in Help viewer. Stick to this clean Markdown subset:

- **Use**: `##` and `###` headings, plain paragraphs, up to two levels of unordered (`- ` / `  - `) or ordered (`1. `) lists, pipe tables with a separator row, fenced code blocks (`` ``` ``), `**bold**`, `*italic*`, `` `code` ``, `[[Label|Page-Name]]` / `[[Page-Name]]` wiki links, and `[label](https://...)` external links (`http://` or `https://` only, URL at most 255 bytes).
- **Avoid**: `#` H1 headings, headings deeper than `###`, lists indented past two levels, blockquotes (`>`), images (`![]()`), HTML tags outside code spans/blocks, and `#anchor` links for within-page jumps (Help strips the fragment).
- **Verify all links**: Every `[[...]]` target must match an existing `wiki/<Target>.md` file.

## Wiring Checklist

When adding a new plugin wiki page:

1. Write `wiki/<Page-Name>.md` following this guide.
2. Add `[[<Display Name>|<Page-Name>]]` (or `[[<Page-Name>]]` when identical) to `wiki/_Sidebar.md` in the exact plugin order from `src/gui/gaudit-task.c`.
3. Add a one-line entry under *The checks* in `wiki/Home.md` so the page is reachable from Home.
4. Set `.wiki = "<Page-Name>",` in `src/plugins/<plugin>/plugin.c`.
5. Add `(list 'more "<Page-Name>")` inside `(list 'note ...)` in `src/plugins/<plugin>/rules/report.scm`, and remove any placeholder comment about a missing wiki page.
6. Update matching `(note ...)` lines in `tests/data/engine/<plugin>-*.out` if the engine golden outputs change.
7. Build and run `ctest` so `gaudit-wiki-help` validates all links, plugin mappings, and reachability, and `test_engine` passes.
