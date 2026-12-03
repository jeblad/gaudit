# gAudit

**A security check-up for your GNOME desktop, written for people who are not security experts.**

gAudit looks at the security state of a Linux computer and explains in plain language what is fine and what needs attention. It does not change anything itself. It checks that the right things are in place and are actually being used. When something is missing, it shows the exact command to fix it, for you to copy or run.

> [!WARNING]
> gAudit is in early development. The framework and the first status checks work, but the privileged checks, the plugin system and the rule engine are still stubs. Do not rely on it to judge the security of a machine yet.

## Overview

Most security tools for Linux are written for administrators. gAudit is for the person who has heard the terms "firewall" and "updates", wants to do the right thing, and needs a clear answer: *is this computer looked after?*

- **Read-only.** gAudit inspects and reports. Updating, scanning and configuring are left to the tools that do the job, such as apt and ClamAV.
- **Honest results.** A green result means "no signs of problems found", never "this computer is safe". When a check cannot tell, it says *unknown* instead of guessing.
- **Defensive by design.** gAudit assumes a compromised machine may try to give misleading answers. It reads system files directly instead of parsing other tools' output, runs each check with the least privileges it needs, and treats everything from child processes as untrusted.

## What it checks today

The Home page gives a quick status that never asks for a password:

| Check | What it looks at |
|---|---|
| Antivirus | Whether a known antivirus program is installed |
| Firewall | Whether a known firewall is installed |
| Automatic updates | Whether security updates are installed automatically |
| Checking for updates | When the package lists were last refreshed |
| Source of security updates | Whether security updates come straight from the distribution, not from a mirror that may lag behind (Debian family) |
| Pending updates | Updates waiting to be installed, following apt's own candidate selection (pinning, backports, phased updates) |
| Packages without a source | Installed packages that no software source offers any more, so they never get security fixes |
| Snap apps | Snaps held back or paused from updating, not updated for a week, or running in developer mode; classic snaps are shown for information (shown only if Snap is installed) |
| Flatpak apps | Apps on runtimes that no longer get security updates, and unused outdated runtimes that can be removed (shown only if Flatpak is installed) |

Deeper checks, such as whether the firewall is actually active or whether virus scans run regularly, will come as plugins with their own options and reports.

> [!NOTE]
> Supported so far: the Debian family (Ubuntu, Debian and derivatives), Fedora, and Arch with its derivatives. gAudit detects the package system and says which checks it does not support there yet. SUSE is planned next.

## What to expect from the results

**Expect findings, even on a computer you look after well.** An automatic audit turns up the dust every system collects: packages left from an older release, a folder that got a second name when the language was changed, a service that came switched on with something you installed. Even a fresh installation can give warnings, because a distribution's defaults are not always the good practice gAudit checks against. A finding is not a mark against you. It is how things look when every corner is checked, and each one comes with an explanation of what it is and what can be done.

**Your own choices may differ from the good practice, and that is fine.** gAudit compares the computer with a good practice, but it cannot know your reasons. You may install updates by hand on purpose, keep a program on an older version for a project, or share a folder because you mean to. Where a setup is often chosen on purpose, gAudit gives a *recommendation* rather than a warning, says why, and leaves it there; recommendations never show on the Home page. Where it gives a warning, it explains what it found, so you can judge whether it was meant.

**It says what it found, not how likely an attack is.** gAudit tells you who can reach what: which files others can read, what is shared on the network, what gets no updates. It does not rate how dangerous that is, because that depends on your computer and its users, which only you know.

## Getting started

### Requirements

- Ubuntu with GNOME (the current development target)
- CMake 3.25 or newer, a C17/C++20 compiler and `pkg-config`
- GTK 4 and libadwaita 1.4 or newer
- gettext

```sh
sudo apt install build-essential cmake pkg-config libgtk-4-dev libadwaita-1-dev gettext desktop-file-utils \
  zlib1g-dev liblz4-dev liblzma-dev libzstd-dev
```

The Flatpak check is optional. Install `libflatpak-dev` to build it. On Fedora, the package checks need `libdnf5-devel`.

### Build and run

```sh
cmake --preset dev
cmake --build --preset dev
build/dev/src/gui/gaudit
```

The `dev` preset runs everything from the build tree, translations included. Use `release` for a build with the installed paths.

> [!TIP]
> On a machine with little memory, limit parallel jobs with `cmake --build --preset dev -j 4`, or define your own presets in a `CMakeUserPresets.json` (ignored by git).

### Run the tests

```sh
ctest --preset dev
```

The tests are small, hand-written programs that use fixtures in `tests/data/`. They cover the model, the status probes, the apt configuration reader and the dpkg/apt package scan.

Developer builds also include `build/dev/tools/gaudit-probe-dump`. It runs the status checks on your machine and prints the raw results, so you can compare them with apt.

## How it is built

```text
GUI (user)  ──>  orchestrator (user)
                   ├─ privileged helper (pkexec, minimal)
                   │     └─ check processes, privileges dropped per check
                   └─ rule engine (Guile, sandboxed, no privileges)
```

| Directory | Contents |
|---|---|
| `src/gui/` | GTK4/libadwaita interface in C |
| `src/model/` | Model in C++ behind a plain C API |
| `src/probe/` | Unprivileged status probes for Home |
| `src/collectors/` | Separate collector programs, such as the Flatpak collector |
| `src/backend/` | Distro backend interface and the Ubuntu implementation |
| `src/helper/`, `src/orchestrator/`, `src/engine/` | Privileged helper, orchestrator and rule engine (stubs) |
| `data/` | Desktop file and polkit policy |
| `po/` | Translations |
| `tests/` | Tests and fixtures |

Design decisions, the threat model and the plugin and trust model are described in [AGENTS.md](AGENTS.md).

## Translations

gAudit uses gettext and ships with a Norwegian Bokmål translation. After changing user-facing text, run:

```sh
cmake --build --preset dev --target update-po
```

Then translate the new strings in `po/<language>.po`. Translations affect security too: a wrong word can make a warning read as harmless. New languages therefore need a native speaker to review them before they ship.

## Acknowledgements

Icons: most are from [adwaita-icon-theme](https://gitlab.gnome.org/GNOME/adwaita-icon-theme) by the GNOME Project, used under the LGPL-3.0 (dual-licensed LGPL-3.0 or CC-BY-SA-3.0); `gaudit-fire-symbolic` is `fire-symbolic` from the GNOME icon library by Jakub Steiner (CC0), renamed, its line thinned from 2 to 1.5 px; `gaudit-home-symbolic` is adwaita-icon-theme's `go-home-symbolic`, renamed (LGPL-3.0). The `gaudit-status-*` shields are adwaita-icon-theme's `security-*` icons, renamed, and two added on the same shield outline with a check mark and a question mark (LGPL-3.0). `gaudit-packages-symbolic`, `gaudit-private-files-symbolic`, `gaudit-reload-symbolic`, `gaudit-information-symbolic` and `gaudit-shared-symbolic` are adwaita-icon-theme's `package-x-generic-symbolic`, `dialog-password-symbolic`, `view-refresh-symbolic`, `dialog-information-symbolic` and `screen-shared-symbolic`, renamed (LGPL-3.0). `gaudit-remove-symbolic`, `gaudit-run-symbolic` and `gaudit-questionmark-symbolic` are `⨯-button-symbolic`, `pegged-wheels-symbolic` and `questionmark-symbolic` from the GNOME icon library by Jakub Steiner (CC0), renamed. `gaudit-exclamationmark-symbolic` is `questionmark-symbolic` with an exclamation mark in place of the question mark (CC0). `gaudit-bug-symbolic` and `gaudit-fileshare-symbolic` are `bug-symbolic` and `manage-symbolic` from the GNOME icon library by Jakub Steiner (CC0), renamed, their lines thinned from 2 to 1.5 px. `gaudit-user-symbolic` and `gaudit-superuser-symbolic` are from the GNOME icon library by Jakub Steiner (CC0), renamed, the second with its front figure set apart for the accent colour. `gaudit-documents-symbolic`, `gaudit-context-menu-symbolic`, `gaudit-backup-symbolic`, `gaudit-snap-symbolic` and `gaudit-publicshare-symbolic` are `emblem-documents-symbolic`, `view-more-symbolic`, `backups-app-symbolic`, `package-snap-symbolic` and `folder-publicshare-symbolic` from the [Yaru](https://github.com/ubuntu/yaru) icon theme, © 2018 Sam Hewitt, used under the CC-BY-SA-4.0, renamed; `gaudit-backup-symbolic` with its frame made heavier, `gaudit-publicshare-symbolic` drawn again with heavier lines. `gaudit-flatpak-symbolic` is the Flatpak logo from [flatpak.org/press](https://flatpak.org/press), used under the [CC-BY-3.0](https://creativecommons.org/licenses/by/3.0/), renamed and changed. `gaudit-appimage-symbolic` is a simplified version of the AppImage logo shown at [appimage.org](https://appimage.org/), from a copy marked CC0, with the rounded square around it taken away and the arrow and gear filled. `gaudit-external-link-symbolic` and `sidebar-show-symbolic` were drawn for gAudit (GPL-3.0-only). The changes to icons (lines thinned or made heavier, the cloud drawn again after another icon's shape) are by John Erling Blad. They are bundled in `data/icons/`, listed in `data/gaudit.gresource.xml`.

Created with assistance from AI tools (Claude Opus) across all parts of this work.

This project was developed independently, with no external financial or institutional support other than the AI tools mentioned.
