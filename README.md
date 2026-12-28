# gAudit

**A security check-up for your GNOME desktop, written for people who are not security experts.**

gAudit inspects the security state of a Linux computer and explains in plain language what is in order and what needs attention. It never takes over your system or makes changes on its own. Instead, it checks that the basics are in place and running, and when something needs fixing, it either points you to the right tool or shows the exact command to copy or run.

> [!WARNING]
> gAudit is in active development (pre-1.0). External third-party plugin loading and release signing workflows are still in progress. Do not rely on it alone to judge the security of a computer yet.

## Overview

Most security tools for Linux are written for system administrators. gAudit is for the person who has heard terms like "firewall" and "updates," wants to do the right thing, and wants a clear answer: *is this computer looked after?*

- **Read-only by default.** gAudit inspects and reports. Updating, virus scanning, and day-to-day management stay with the tools built for those jobs, such as `apt` and ClamAV. Changes happen only when you ask for them on a fix page, showing the exact command or file to be written beforehand.
- **Honest results.** A green check mark means "no signs of problems found," never "this computer is safe." When a check cannot determine something, it reports *unknown* instead of guessing.
- **Defensive by design.** gAudit assumes a compromised user account may try to mislead it. It reads system files directly instead of parsing other tools' output where possible, runs each check with the least privileges needed, uses a privileged helper via `pkexec` only when administrator rights are required, and treats all output from child processes as untrusted.

## What it checks

gAudit groups its checks on **Home** by area and lets you choose a **report level** (*Quick*, *Normal*, *Thorough*, *Extra thorough*) from the header bar. *Quick* runs without a password; checks that need administrator rights wait until you press the switch in the header bar.

| Check | What it looks at |
|---|---|
| **This computer** | System identification, dangerous code-loading environment variables (`LD_LIBRARY_PATH`, `LD_PRELOAD`, etc.), and gAudit's own self-check (*Thorough*) |
| **Private Files** | Keys, passwords, and credentials that other accounts can reach (known places at *Quick*; full home folder and selected folders at *Thorough*) |
| **Updates** | Automatic updates, when updates were last checked for, pending updates, source of security updates, packages without a source, downloaded software (Zoom, Discord, CUDA), and package file checksums (*Thorough*) |
| **Flatpak** | Automatic updates, sandbox permissions, unverified publishers, end-of-life or removed apps and runtimes, and unused parts left behind (shown when Flatpak is installed) |
| **Snap** | Automatic refreshes, confinement (`strict`, `classic`, `devmode`), connected interfaces, local or held snaps, and unused bases or content snaps (shown when Snap is installed) |
| **AppImage** | Standalone `.AppImage` files in common folders—build age, older duplicate copies, missing signatures, and missing update information (shown when AppImages are found) |
| **Firewall** | Enabled firewall (`ufw`, `firewalld`, `nftables`), listening network services, and active `nftables` input rules (*Normal*, requires administrator rights) |
| **Remote Access** | GNOME Remote Desktop and Remote Login status, with the option to lock or unlock access |
| **Antivirus** | Whether ClamAV is installed, whether its virus signatures are up to date, and whether scheduled scans are configured |
| **Backup** | Configured backups (Pika Backup, Déjà Dup, Borg, restic, duplicity), when they last ran, and whether they are stored on another disk |
| **Shared Folders** | Local network file sharing (Samba, GNOME Sharing, media sharing, NFS, FTP, local web servers) and duplicate `Public` folders |
| **File Sharing** | Continuous peer-to-peer file sharing (qBittorrent, Transmission, Deluge, Nicotine+, etc.), internet tunnels, and remote control settings |
| **Cloud Services** | Desktop cloud sync clients (Dropbox, Nextcloud, ownCloud, OneDrive, Insync, pCloud, MEGA, Tresorit, Jottacloud, `rclone`), encryption status, and secrets inside synced folders (*Thorough*) |

User-facing explanations of each check and finding live in the [gAudit Wiki](https://github.com/jeblad/gaudit/wiki).

> [!NOTE]
> Supported distributions so far: the Debian family (Ubuntu, Debian, and derivatives), Fedora, and Arch with its derivatives. gAudit detects which package system is present and marks unsupported checks as *Not supported on this system yet*. SUSE is planned next.

## What to expect from the results

**Expect findings, even on a well-maintained computer.** An automated check turns up the dust every system collects over time: packages left over from an older release, a folder that got a second name when the system language changed, or a service switched on by something you installed. Even a fresh installation can raise warnings, because distribution defaults do not always match good security practice. A finding is not a mark against you—each one includes an explanation of what was found and what you can do.

**Your own choices may differ, and that is fine.** gAudit compares your system with good practice, though it cannot know your reasons. You might install updates manually on purpose, pin a package version for a project, or share a folder intentionally. For setups that are often deliberate, gAudit shows a *recommendation* rather than a warning and never brings it up on Home.

**Facts, not threat levels.** gAudit tells you who can reach what: which files others can read, what is exposed on the network, or what gets no updates. It does not try to score how likely an attack is, because that depends on your computer and how you use it.

## Getting started

### Requirements

- Ubuntu with GNOME (the primary development target)
- CMake 3.25 or newer, a C17/C++20 compiler, and `pkg-config`
- GTK 4 and libadwaita 1.5 or newer
- `gettext`, `desktop-file-utils`, `guile-3.0`, `libcap`, `libseccomp`, and `libsodium`

```sh
sudo apt install build-essential cmake pkg-config libgtk-4-dev libadwaita-1-dev gettext desktop-file-utils \
  guile-3.0-dev libcap-dev libseccomp-dev libsodium-dev zlib1g-dev liblz4-dev liblzma-dev libzstd-dev
```

Optional collectors at build time:

- **Flatpak check:** `libflatpak-dev`
- **Snap check:** `libjson-glib-dev`
- **Fedora package checks:** `libdnf5-devel` (on Fedora)
- **Arch package checks:** `libalpm` via `pacman` (on Arch and derivatives)

### Build and run

```sh
cmake --preset dev
cmake --build --preset dev
build/dev/src/gui/gaudit
```

The `dev` preset runs everything from the build tree, including translations, collectors, schemas, and rules. Use `release` for a build with installed system paths.

> [!TIP]
> On a machine with limited memory, cap parallel jobs with `cmake --build --preset dev -j 4`, or define your own presets in `CMakeUserPresets.json` (ignored by git).

### Run the tests

```sh
ctest --preset dev
```

The tests are small, hand-written programs using fixtures in `tests/data/`. They cover the model, status probes, `apt` configuration and package scanning, the sandbox and rule engine, and plugin collectors and parsers.

Developer builds also build tools in `build/dev/tools/` (`gaudit-probe-dump` and `gaudit-secret-scan`) to inspect raw probe output locally, and `tools/distro-test.sh` runs container-based tests for other distributions using rootless `podman`.

## How it is built

```text
GUI (user)  ──>  orchestrator (user)
                   ├─ privileged helper (pkexec, minimal)
                   │     └─ check processes, privileges dropped per check
                   └─ rule engine (Guile, playpen, no privileges)
```

| Directory | Contents |
|---|---|
| `src/gui/` | GTK 4 / libadwaita interface in C |
| `src/model/` | Model in C++ behind a plain C API |
| `src/probe/` | Unprivileged status probes, no GTK |
| `src/backend/` | Distro backend interface (`debian/`, `fedora/`, `arch/`, `generic/`) |
| `src/collectors/` | Separate collector programs (Flatpak, Snap, dnf, pacman) |
| `src/plugins/` | Built-in core plugins (one folder per plugin) |
| `src/helper/` | Privileged `pkexec` helper, seccomp sandbox, lease, self-check, and safe config writer |
| `src/orchestrator/` | Unprivileged session and collection coordinator |
| `src/engine/` | Guile 3.0 rule engine confined in a playpen |
| `data/` | Desktop file, polkit policy, GSettings schema, and bundled icons |
| `po/` | Translations and polkit ITS rules |
| `tests/` | Hand-written tests and fixtures |
| `tools/` | Developer inspection tools and container test script |

Design decisions, the threat model, and the plugin and trust model are documented in [AGENTS.md](AGENTS.md).

## Translations

gAudit uses `gettext` and ships with a Norwegian Bokmål (`nb`) translation. After changing user-facing text, run:

```sh
cmake --build --preset dev --target update-po
```

Then translate the updated strings in `po/<language>.po` (and plugin `.po` files where applicable). Because a mistranslation can make a security warning read as harmless, new languages require review by a native speaker before shipping.

## Acknowledgements

Icons: most are from [adwaita-icon-theme](https://gitlab.gnome.org/GNOME/adwaita-icon-theme) by the GNOME Project, used under the LGPL-3.0 (dual-licensed LGPL-3.0 or CC-BY-SA-3.0); `gaudit-page-firewall-symbolic` is `fire-symbolic` from the GNOME icon library by Jakub Steiner (CC0), renamed, its line thinned from 2 to 1.5 px; `gaudit-page-home-symbolic` is adwaita-icon-theme's `go-home-symbolic`, renamed (LGPL-3.0). The `gaudit-status-*` shields are adwaita-icon-theme's `security-*` icons, renamed, and four added on the same shield outline with a check mark, a question mark, an exclamation mark and a cross, the inside of each colored for what it says (LGPL-3.0). `gaudit-page-updates-symbolic`, `gaudit-page-private-files-symbolic`, `gaudit-reload-symbolic` and `gaudit-page-remote-access-symbolic` are adwaita-icon-theme's `package-x-generic-symbolic`, `dialog-password-symbolic`, `view-refresh-symbolic` and `screen-shared-symbolic`, renamed (LGPL-3.0). The `gaudit-row-*` icons (ok, info, warning, error, question) were drawn for gAudit by John Erling Blad. `gaudit-run-symbolic` and `gaudit-row-question-waiting-symbolic` are `pegged-wheels-symbolic` and `questionmark-symbolic` from the GNOME icon library by Jakub Steiner (CC0), renamed. `gaudit-page-antivirus-symbolic` and `gaudit-page-file-sharing-symbolic` are `bug-symbolic` and `manage-symbolic` from the GNOME icon library by Jakub Steiner (CC0), renamed, their lines thinned from 2 to 1.5 px. `gaudit-user-symbolic` and `gaudit-superuser-symbolic` are from the GNOME icon library by Jakub Steiner (CC0), renamed, the second with its front figure set apart for the accent color. `gaudit-documents-symbolic`, `gaudit-context-menu-symbolic`, `gaudit-page-backup-symbolic`, `gaudit-page-snap-symbolic` and `gaudit-page-shared-folder-symbolic` are `emblem-documents-symbolic`, `view-more-symbolic`, `backups-app-symbolic`, `package-snap-symbolic` and `folder-publicshare-symbolic` from the [Yaru](https://github.com/ubuntu/yaru) icon theme, © 2018 Sam Hewitt, used under the CC-BY-SA-4.0, renamed; `gaudit-page-backup-symbolic` with its frame made heavier, `gaudit-page-shared-folder-symbolic` drawn again with heavier lines. `gaudit-page-flatpak-symbolic` is the Flatpak logo from [flatpak.org/press](https://flatpak.org/press), used under the [CC-BY-3.0](https://creativecommons.org/licenses/by/3.0/), renamed and changed. `gaudit-page-appimage-symbolic` is a simplified version of the AppImage logo shown at [appimage.org](https://appimage.org/), from a copy marked CC0, with the rounded square around it taken away and the arrow and gear filled. `gaudit-external-link-symbolic`, `gaudit-trash-symbolic` and `sidebar-show-symbolic` were drawn for gAudit (GPL-3.0-only). The changes to icons (lines thinned or made heavier, the cloud drawn again after another icon's shape, and every plain color set to the gray of `gaudit-page-home-symbolic`, #2e3436, where it was another gray or black) are by John Erling Blad. They are bundled in `data/icons/`, listed in `data/gaudit.gresource.xml`.

Created with assistance from AI tools (Claude Opus) across all parts of this work.

This project was developed independently, with no external financial or institutional support other than the AI tools mentioned.
