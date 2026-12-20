# Style Guide for the gAudit Application

This guide collects the UI layout, interaction, feedback, and wording rules for gAudit's GTK4/libadwaita interface. Keep developer guides in `docs/`, outside `wiki/`, so `gaudit-wiki-help` does not ship them as user Help. For documentation style, see [the plugin page style guide](wiki-plugin-style-guide.md) and [the group and topic subpage style guide](wiki-group-style-guide.md).

## Window, Navigation, and Pages

- **Single window with sidebar**: Place the sidebar (`Audit Center`) beside the content when wide and over it when narrow; picking an entry in narrow mode hides the sidebar again. Rely on GTK for left-to-right and right-to-left mirroring—never hardcode left or right in icons or margins.
- **Flat sidebar, accent for current page only**: The sidebar lists *Home* and one flat entry per plugin (never child levels). Each icon sits on a gray disc; use the accent color solely to mark the open page ("you are here"). Hover highlights the row only.
- **Three page levels plus Information**:
  - **Home**: *This computer* followed by one group per applicable plugin. Groups that do not apply on the machine are hidden; an applicable plugin with no report at the chosen **report level** still shows a group explaining that. Home never has a run button.
  - **Plugin page (page 2)**: Shield at the top, *Set Up* (when essential setup is missing), *Parameters* (when the plugin has any, never in *Preferences*), then *Report*, each with its own heading and one-to-two-line lead.
  - **Detail / fix page (page 3, behind a chevron)**: Solves one problem and nothing else. Rows share a page only when they have the exact same fix.
  - **Information (page 0, via header menu)**: Plain text only, structured as *What It Does*, *Why It Matters*, and *How*.
- **Browser-style history**: *Back* and *Forward* live at the start of the content header bar. Never put a separate back button on a page. Changing the report level, pressing *Reload*, or pressing *Update* refreshes in place without adding a history step. Navigating back to a page 3 rebuilds it from the exact matching collection line (or leaves the button gray if that item is gone or changed).
- **Header bar end controls** *(outside in)*: context menu (*Information*, *About*), report level selector (*Quick*, *Normal*, *Thorough*), *Reload* (omitted on static/fix pages), and the administrator switch.
- **Administrator rights**: Only the switch in the header bar may trigger the password dialog. Waiting runs show a question mark, a toast naming what waits, and an accent disc behind the switch; the toast stays until the wait ends. Nothing may steal focus while the password dialog is open. Never use red for elevated state (red means a serious finding).

## Standard Control Patterns

- **Shield and status**: The shield stays at the top of the main area (never vertically centered). Show the question mark—never a spinner—while the state is unknown or the page waits for user input.
- **Conf pages** *(for gAudit's own settings/files)*: Show exactly what is written where before pressing anything. Action button at the far right (accent, default, short verb such as *Apply* or *Switch On*); *Undo* at the far left (plain, never default, with a tooltip saying what it undoes). Keep them separate so a double click cannot trigger *Undo*. A grayed default button loses its accent.
- **Sequence dialogs**: Show each step's explanation, its buttons underneath, its result below the buttons, and the next step below that. The newest step's button is the default. Completed step buttons turn gray. Pages grow downward only—never push visible content down to insert notes.
- **Commands ("what you see is what you get")**: Command fields show the exact command and options left-to-right, unselected, with a copy button. Explain side-effect flags (such as `-y`) in plain text before the field. Never run compound commands, pipes, or shells; the helper validates against its own fixed table.

## Groups and Text Limits

- **Rows only**: A group contains only rows belonging to that group. Never place loose notes or general caveats between groups; background belongs in the wiki, and item-specific facts belong on the row itself.
- **Short text budgets**:
  - Group description: at most **120 characters** in English so it fits within two lines even in longer translations.
  - Empty-group row subtitle: at most **50 characters** in English (one line).
  - Regular row subtitles: may span multiple lines when listing distinct facts separated with ` · ` (via `join`, with `upcase` on the first fragment; never begin a lowercased fragment with a capitalized tool or proper name).
- **One Home row per group**: Mirror the worst verdict in the group, naming up to three items plus `"and N more"`, or summarizing cleanly when ok. Facts-only groups get no Home row.
- **Per-group timestamps on Home**: Omit `"Checked at <time>"` on Home groups while all visible checks share the same timestamp; show the timestamps only when at least one group differs (for example, after re-running one plugin later or keeping an earlier result).
- **One group per target**: Distinct destinations get separate groups with their own chevron and page 3 (for example, *Secondary Copies on External Disks* and *Secondary Copies in the Cloud*).
- **Report refreshes preserve context**: Updating rows in place must not jump scroll position, move focus, or wipe unsubmitted text fields; if groups change, preserve scroll position.

## In-Group Editing and Pool Lists

Use in-group editing only for lightweight lists with no multi-step flow or *Undo* requirement:

- **Select, then edit**: Clicking a row only selects it. The last row of the group is `+` when nothing is selected, or the inline edit controls (such as display name and bin) for the selected row. Clicking the selected row again or pressing `Esc` clears the selection and discards unsaved edits.
- **Responses as toasts**: Report edit outcomes (success, refusal, validation error) as toasts at the bottom of the window—never by appending a status row to the group. Keep toast text at most **70 characters** in English. Errors and warnings stay until dismissed or leaving the page; confirmations disappear automatically.
- **Run button placement and availability**: Place the run icon at the far end of the `+` row, visually separated from the pool controls. Show it only when something can actually be brought up to date, and gray it out (with an explanatory tooltip) while a copy or upload is running.
- **Slots, not copies (rotating pools)**: Each row represents a slot in a rotating pool (`<Service> #n` or the user's custom name), not an individual snapshot. Renaming happens inline in the slot row and never asks for a password.
- **Consistent behavior across modes**: A pool behaves the same whether managed by root or written to a user cloud folder. Root-kept mode adds only what it can observe (whether each copy has reached the service), and shows an upload row only when an upload has failed.

## Error States and Long-Running Jobs

- **Blocking group errors**: When a prerequisite error must be resolved before the pool can be used (for example, root's pool disagreeing with the user's setup, or an unfinished move), that error is not a copy and must never appear as one. Show it as the last row where `+` would normally sit, hide `+` and the run button, and gray out all slot rows until fixed. Returning from page 3 after fixing rebuilds the group so it opens intact.
- **Long jobs (such as moving copies)**: Show a last row with a spinner, status text, and *Cancel*. Emit a toast at the bottom of the window for each completed step, and send ongoing progress through system notifications.

## Feedback, Notifications, and Confirmations

- **Match progress to who started it**: Operations started manually by the user report progress every minute. Scheduled or automatic background operations send only a single final notification.
- **Report final states, not transient states**: Never send a notification saying work is still in progress if it might already be finished by the time the user reads it. For root-kept cloud copies, wait until the copy reaches the service before sending the final notification.
- **Do not re-ask settled choices**: Confirmation or follow-up pages must not re-ask settings already established in setup (such as how many copies to keep or how often to run); state plainly that the existing setup stays as chosen.
- **Make verification possible**: Whenever asking the user to confirm completion of a move or deletion-enabling step, list each copy with its exact byte size and provide a copyable command to checksum each copy at the service/destination. Moved copies keep their existing names so users can locate and verify them easily.

## Text, Terminology, and i18n

- **American English** in all source strings (`color`, `behavior`, `center`, `license`, `recognize`, `synchronize`, `canceled`, `gray`, `judgment`, `defense`).
- **Voice in UI copy**: Refer to the app as *the program* and the machine as *the computer* in running text; reserve *gAudit* for the app title, desktop file, and About dialog.
- **Plain text for system values**: Escape or treat hostnames, paths, and external strings strictly as plain text—never markup.
- **Canonical terms**: Use `wiki/Glossary.md` consistently (*sidebar*, *header bar*, *report level*, *administrator rights*, *plugged in*, *playpen*, *ok*, *warning*, *recommendation*, *unknown*, *not supported*, etc.).
- **Inline term help (built in Help and app top/header descriptions)**: Mark difficult technical terms (`[[label|Glossary#key]]`) in link/accent color with a colored dotted underline (distinct from solid navigation links) that opens a popover with that single term's extract from `Glossary`—after a short hover delay, or immediately on click—instead of navigating away to `Glossary`. In the app UI, restrict term links strictly to top-of-page descriptions (report description/lead/intro notes, fix/setup intro labels) and, only when strictly necessary, group header descriptions; **never** use term links inside group rows. Place a link to `Glossary` in the Help footer.
- **Short sentences and lists**: Keep clauses short so translations stay natural. Present multi-item lists inside explanations as colon + `• item` lines (lowercase, no trailing period) rather than comma-heavy prose. In Norwegian (`nb.po`), use moderate Bokmål and avoid `-s` possessives on program or package names (use *garpegenitiv* `sin`/`sine` or `til …`).
