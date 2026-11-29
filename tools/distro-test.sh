#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
#
# Build and test gAudit on another distribution in a throwaway container,
# then remove everything again. Not part of ctest; run it on demand.
#
#   tools/distro-test.sh fedora|arch|opensuse|debian [--keep-image]
#
# Uses rootless podman. The source tree is mounted read-only; the build
# happens inside the container and disappears with it (--rm). The image is
# removed afterwards unless --keep-image is given, so nothing stays on disk.
# The container needs network access to install build dependencies.
set -eu

usage() {
    echo "usage: $0 fedora|arch|opensuse|debian [--keep-image]" >&2
    exit 2
}

[ $# -ge 1 ] || usage
distro=$1
keep_image=no
[ "${2:-}" = "--keep-image" ] && keep_image=yes

# Package names per distribution. They follow each distribution's naming
# and should be checked on the first run, when they have not been before.
case "$distro" in
    fedora)
        image=registry.fedoraproject.org/fedora:latest
        install='dnf -y install gcc gcc-c++ cmake pkgconf-pkg-config gettext desktop-file-utils
                 gtk4-devel libadwaita-devel flatpak-devel json-glib-devel libdnf5-devel util-linux
                 zlib-devel lz4-devel xz-devel libzstd-devel libcap-devel libseccomp-devel'
        # Both package rows get something to count:
        #  - upgradable: downgrade one harmless package that came from
        #    "updates" to its version in "fedora", so an upgrade exists;
        #  - without a source: disable the Cisco openh264 repository, so the
        #    installed openh264 is offered by no enabled repository.
        # Repositories live in /usr/share/dnf5/repos.d (owned by the package);
        # dnf5 takes local changes from /etc/dnf/repos.override.d. The exact
        # numbers do not matter; they must match what dnf reports.
        prepare='from_updates=$(dnf -q repoquery --installed --queryformat "%{from_repo}:%{name} " 2>/dev/null
                   | tr " " "\\n" | sed -n "s/^updates://p"
                   | grep -v -E "^(glibc|systemd|rpm|dnf|libdnf|python3|bash|coreutils|filesystem|setup)" || true);
                 echo "== installed from updates (candidates): $(echo "$from_updates" | grep -c .)";
                 for p in $from_updates; do
                   if dnf -y -q downgrade $p >/dev/null 2>&1; then
                     echo "== prepared: downgraded $p"; break; fi; done;
                 mkdir -p /etc/dnf/repos.override.d
                 && printf "[fedora-cisco-openh264]\\nenabled=0\\n" > /etc/dnf/repos.override.d/99-gaudit-test.repo
                 && echo "== prepared: openh264 repository disabled; enabled repositories now:"
                 && dnf -q repo list | sed 1d;
                 raise=$(dnf -q --enablerepo=updates-testing check-upgrade 2>/dev/null
                   | awk "NF==3 && \$3 == \"updates-testing\" {print \$1; exit}");
                 if [ -n "$raise" ] && dnf -y -q --enablerepo=updates-testing upgrade "$raise" >/dev/null 2>&1;
                 then echo "== prepared: $raise from updates-testing, above the enabled sources";
                 else echo "== prepared: nothing raised from updates-testing"; fi'
        # dnf's own view, for comparison with the collector (test only; the
        # product never parses tool output).
        compare='echo "== dnf: upgradable / extras (as root, cache only)"
                 dnf -q --cacheonly check-upgrade | grep -c "\." || true
                 dnf -q --cacheonly list --extras | grep -c "\." || true
                 echo "== collector list (nobody): packages per group (0 above, 1 leftover, 2 other)"
                 runuser -u nobody -- /build/src/collectors/dnf/gaudit-dnf-probe list > /tmp/list || echo "exit $?"
                 sed -n "s/.*(group \([0-9]\)).*/\1/p" /tmp/list | sort | uniq -c
                 tail -n 1 /tmp/list; head -n 5 /tmp/list'
        ;;
    arch)
        image=docker.io/library/archlinux:latest
        install='pacman -Syu --noconfirm base-devel cmake gettext desktop-file-utils
                 gtk4 libadwaita flatpak json-glib zlib lz4 xz zstd libcap libseccomp'
        # Foreign packages: disable [extra] after everything is installed, so
        # packages from there are offered by no configured repository.
        prepare='sed -i "/^\\[extra\\]/,/^Include/ s/^/#/" /etc/pacman.conf
                 && echo "== prepared: [extra] disabled; repositories now:"
                 && grep "^\\[" /etc/pacman.conf;
                 d=$(ls -d /var/lib/pacman/local/xz-[0-9]* | head -n 1);
                 sed -i "/^%VERSION%\$/{n;s/^/99:/}" "$d/desc"
                 && mv "$d" "/var/lib/pacman/local/xz-99:${d#/var/lib/pacman/local/xz-}"
                 && echo "== prepared: xz marked as a higher version than its repository has"'
        # pacman's own view, for comparison (test only).
        compare='echo "== pacman: upgradable / foreign"
                 pacman -Qu 2>/dev/null | grep -vc "\\[ignored\\]" || true
                 pacman -Qm 2>/dev/null | grep -c . || true
                 echo "== collector list (nobody): packages per group (0 above, 1 leftover, 2 other)"
                 runuser -u nobody -- /build/src/collectors/pacman/gaudit-pacman-probe list > /tmp/list || echo "exit $?"
                 sed -n "s/.*(group \([0-9]\)).*/\1/p" /tmp/list | sort | uniq -c
                 tail -n 1 /tmp/list; head -n 5 /tmp/list'
        ;;
    opensuse)
        image=registry.opensuse.org/opensuse/tumbleweed:latest
        install='zypper --non-interactive install gcc gcc-c++ cmake pkgconf gettext-tools
                 desktop-file-utils gtk4-devel libadwaita-devel flatpak-devel json-glib-devel util-linux
                 zlib-devel liblz4-devel xz-devel libzstd-devel libcap-devel libseccomp-devel'
        ;;
    debian)
        image=docker.io/library/debian:stable
        install='apt-get update && apt-get -y install build-essential cmake pkg-config gettext
                 desktop-file-utils libgtk-4-dev libadwaita-1-dev libflatpak-dev libjson-glib-dev
                 zlib1g-dev liblz4-dev liblzma-dev libzstd-dev libcap-dev libseccomp-dev
                 guile-3.0-dev'
        # Automatic updates as Debian sets them up: unattended-upgrades, and
        # its setting switched on the way dpkg-reconfigure does (20auto-upgrades).
        prepare='DEBIAN_FRONTEND=noninteractive apt-get -y install unattended-upgrades >/dev/null
                 && printf "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
                    > /etc/apt/apt.conf.d/20auto-upgrades
                 && echo "== prepared: unattended-upgrades installed, 20auto-upgrades on";
                 down=no;
                 for p in $(dpkg-query -W -f "\${Package}\n"); do
                   case "$p" in libc6|libc-bin|base-files|dpkg|apt|libapt*|bash|coreutils|perl-base|libssl*|openssl|libgcc*|libstdc*|gcc*|cpp*|g++*|libc6-dev|linux-libc-dev) continue;; esac;
                   m=$(apt-cache madison "$p" 2>/dev/null);
                   sec=$(echo "$m" | grep -- "-security" | head -n 1 | cut -d "|" -f 2 | tr -d " ");
                   [ -n "$sec" ] || continue;
                   [ "$sec" = "$(dpkg-query -W -f "\${Version}" "$p")" ] || continue;
                   old=$(echo "$m" | grep -v -- "-security" | grep -v -- "-updates" | head -n 1 | cut -d "|" -f 2 | tr -d " ");
                   [ -n "$old" ] && [ "$old" != "$sec" ] || continue;
                   if DEBIAN_FRONTEND=noninteractive apt-get -y -q --allow-downgrades --no-remove install "$p=$old" >/dev/null 2>&1;
                   then echo "== prepared: $p downgraded from $sec (security) to $old"; down=yes; break; fi;
                 done;
                 [ "$down" = yes ] || echo "== prepared: no package from the security suite to downgrade"'
        # apt's own view, for comparison with the Updates collection (test
        # only; the product never parses tool output).
        compare='echo "== apt-config: APT::Periodic"
                 apt-config dump | grep "^APT::Periodic" || true
                 echo "== timers.target.wants and masks"
                 ls -l /etc/systemd/system/timers.target.wants/ 2>/dev/null || echo "(none)"
                 ls -l /etc/systemd/system/apt-daily*.timer 2>/dev/null || echo "(no masks)"
                 ls /usr/lib/systemd/system/apt-daily*.timer /lib/systemd/system/apt-daily*.timer 2>/dev/null || true
                 echo "== the stamps apt.systemd.daily touches"
                 grep -o "[A-Za-z_-]*-stamp" /usr/lib/apt/apt.systemd.daily | sort -u || true
                 echo "== /var/lib/apt/periodic"
                 ls -l /var/lib/apt/periodic/ 2>/dev/null || echo "(none)"
                 echo "== apt: upgradable / from a security suite"
                 apt-get -s -q upgrade 2>/dev/null | grep -c "^Inst" || true
                 apt-get -s -q upgrade 2>/dev/null | grep "^Inst" | grep -c -- "-security" || true
                 apt-get -s -q upgrade 2>/dev/null | grep "^Inst" || true
                 echo "== gaudit-orchestrator updates quick (root)"
                 sh -c "/build/src/orchestrator/gaudit-orchestrator updates quick; true"
                 echo "== gaudit-orchestrator updates quick (nobody)"
                 runuser -u nobody -- /build/src/orchestrator/gaudit-orchestrator updates quick || echo "exit $?"
                 echo "== gaudit-helper integrity (root), last lines"
                 /build/src/helper/gaudit-helper integrity | tail -n 4 || echo "exit $?"'
        ;;
    *)
        usage
        ;;
esac

compare=${compare:-true}
prepare=${prepare:-true}

# The package lists above are wrapped for reading; a newline would end the
# command in the container's shell, so make each one a single line.
install=$(printf '%s' "$install" | tr '\n' ' ')
prepare=$(printf '%s' "$prepare" | tr '\n' ' ')

command -v podman >/dev/null || { echo "podman is not installed" >&2; exit 1; }

src=$(cd "$(dirname "$0")/.." && pwd)

echo "== $distro: $image"
status=0
# The package integrity check runs as root with CAP_DAC_READ_SEARCH only,
# which rootless podman does not give by default.
podman run --rm --pull=newer --cap-add=DAC_READ_SEARCH \
    --volume "$src:/src:ro,Z" \
    "$image" \
    sh -euc "
        $install
        cmake -S /src -B /build -DCMAKE_BUILD_TYPE=Debug -DGAUDIT_DEVELOPER_BUILD=ON
        cmake --build /build -j 4
        ctest --test-dir /build --output-on-failure -j 2
        $prepare
        echo '== gaudit-helper selftest (root)'
        /build/src/helper/gaudit-helper selftest || echo \"exit \$?\"
        echo '== gaudit-probe-dump (root)'
        /build/tools/gaudit-probe-dump || true
        # The package scan is meant to run without privileges.
        echo '== gaudit-probe-dump (nobody)'
        runuser -u nobody -- /build/tools/gaudit-probe-dump || true
        for c in /build/src/collectors/*/gaudit-*-probe; do
            [ -x \"\$c\" ] || continue
            echo \"== \$c (nobody)\"
            # Flatpak's and Snap's take only \"apps\"; the package collectors none.
            case \"\$c\" in *flatpak*|*snap*) mode=apps ;; *) mode= ;; esac
            runuser -u nobody -- \"\$c\" \$mode || echo \"exit \$?\"
        done
        $compare
    " || status=$?

if [ "$keep_image" = no ]; then
    podman rmi "$image" >/dev/null 2>&1 || true
    echo "== removed image $image"
fi

[ "$status" -eq 0 ] && echo "== $distro: OK" || echo "== $distro: FAILED ($status)"
exit "$status"
