/* SPDX-License-Identifier: GPL-3.0-only */
/* Writing configuration as root, on a tree built here (owned by whoever
 * runs the test, standing in for root): gAudit creates and replaces only
 * its own files, stops at anything it did not write or that changed,
 * never follows a link, refuses folders others can write, and its
 * automatic-updates drop-in is read as on by gAudit's own apt reader. */
#include "apt-conf.h"
#include "automatic.h"
#include "flatpak-auto.h"
#include "flatpak-lines.h"
#include "fp-auto-system.h"
#include "conf-write.h"
#include "sha256.h"
#include "ssh-brake-set.h"
#include "netguard-set.h"
#include "xs-set.h"
#include "box.h"
#include "ssh-brake.h"

#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

#define CHECK(expr)                                                     \
    do {                                                                \
        if (!(expr)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n",                \
                    __FILE__, __LINE__, #expr);                         \
            failures++;                                                 \
        }                                                               \
    } while (0)

#define CHECK_R(expr, want)                                             \
    do {                                                                \
        gaudit_conf_result got_ = (expr);                               \
        if (got_ != (want)) {                                           \
            fprintf(stderr, "%s:%d: %s gave %s, not %s\n", __FILE__,     \
                    __LINE__, #expr, gaudit_conf_result_name(got_),     \
                    gaudit_conf_result_name(want));                     \
            failures++;                                                 \
        }                                                               \
    } while (0)

static char base[] = "/tmp/gaudit-conf-XXXXXX";

static char *at(const char *rel)
{
    static char p[4][512];
    static int i;
    i = (i + 1) % 4;
    snprintf(p[i], sizeof p[i], "%s/%s", base, rel);
    return p[i];
}

static void put(const char *rel, const char *text)
{
    FILE *f = fopen(at(rel), "w");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

static char *get(const char *rel)
{
    static char buf[8192];
    FILE *f = fopen(at(rel), "r");
    if (f == NULL)
        return NULL;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = '\0';
    return buf;
}

static int exists(const char *rel)
{
    struct stat st;
    return lstat(at(rel), &st) == 0;
}

static int rm_one(const char *path, const struct stat *sb, int flag, struct FTW *ftw)
{
    (void)sb; (void)flag; (void)ftw;
    return remove(path);
}

static void sha256_vectors(void)
{
    char hex[65];
    gaudit_sha256_hex("", 0, hex);
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    gaudit_sha256_hex("abc", 3, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    gaudit_sha256_hex(two, strlen(two), hex);
    CHECK(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
    static char million[1000000];
    memset(million, 'a', sizeof million);
    gaudit_sha256_hex(million, sizeof million, hex);
    CHECK(strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0);
}

#define TARGET GAUDIT_AUTOMATIC_PATH

int main(void)
{
    sha256_vectors();

    if (mkdtemp(base) == NULL)
        return 1;
    umask(022);
    mkdir(at("etc"), 0755);
    mkdir(at("etc/apt"), 0755);
    mkdir(at("etc/apt/apt.conf.d"), 0755);
    mkdir(at("usr"), 0755);
    mkdir(at("usr/bin"), 0755);
    mkdir(at("var"), 0755);
    mkdir(at("var/lib"), 0755);
    put("usr/bin/unattended-upgrade", "#!/bin/sh\n");
    put("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"0\";\n");

    gaudit_conf_env env = { .root = base, .register_dir = "var/lib/gaudit", .owner = geteuid() };
    int on = -1;

    /* Off before, as the distribution's file says. */
    CHECK(gaudit_apt_unattended_upgrade(at("etc/apt/apt.conf"), at("etc/apt/apt.conf.d"), &on)
          == GAUDIT_BACKEND_OK && on == 0);

    /* Created, exactly the template, readable by all, listed. */
    CHECK_R(gaudit_automatic_updates_on(&env), GAUDIT_CONF_WRITTEN);
    CHECK(get(TARGET) != NULL && strcmp(get(TARGET), gaudit_automatic_content) == 0);
    struct stat st;
    CHECK(stat(at(TARGET), &st) == 0 && (st.st_mode & 07777) == 0644);
    CHECK(get("var/lib/gaudit/written") != NULL
          && strstr(get("var/lib/gaudit/written"), " core.updates.automatic on " TARGET "\n") != NULL);
    char tid[64], values[64];
    CHECK(gaudit_conf_owned(&env, TARGET, tid, values) == 1
          && strcmp(tid, GAUDIT_AUTOMATIC_TEMPLATE) == 0 && strcmp(values, "on") == 0);
    /* gAudit's reader sees it on: it comes after 20auto-upgrades. */
    CHECK(gaudit_apt_unattended_upgrade(at("etc/apt/apt.conf"), at("etc/apt/apt.conf.d"), &on)
          == GAUDIT_BACKEND_OK && on == 1);
    /* No temporary file left where apt reads. */
    CHECK(!exists("etc/apt/apt.conf.d/.gaudit-new.52gaudit-automatic-updates"));

    /* A later file turns it off again: gAudit's file stays as it is, the
     * check afterwards tells. */
    put("etc/apt/apt.conf.d/99local", "APT::Periodic::Unattended-Upgrade \"0\";\n");
    CHECK(gaudit_apt_unattended_upgrade(at("etc/apt/apt.conf"), at("etc/apt/apt.conf.d"), &on)
          == GAUDIT_BACKEND_OK && on == 0);
    CHECK_R(gaudit_automatic_updates_on(&env), GAUDIT_CONF_UNCHANGED);
    remove(at("etc/apt/apt.conf.d/99local"));

    /* Edited by someone: neither replaced nor removed. */
    FILE *f = fopen(at(TARGET), "a");
    fputs("// mine\n", f);
    fclose(f);
    CHECK_R(gaudit_automatic_updates_on(&env), GAUDIT_CONF_EDITED);
    CHECK_R(gaudit_automatic_updates_remove(&env), GAUDIT_CONF_EDITED);
    CHECK(strstr(get(TARGET), "// mine") != NULL);
    CHECK(gaudit_conf_owned(&env, TARGET, NULL, NULL) == 0);

    /* As written again: removed, and gone from the register. */
    put(TARGET, gaudit_automatic_content);
    CHECK_R(gaudit_automatic_updates_remove(&env), GAUDIT_CONF_REMOVED);
    CHECK(!exists(TARGET));
    CHECK(strstr(get("var/lib/gaudit/written"), TARGET) == NULL);
    CHECK_R(gaudit_automatic_updates_remove(&env), GAUDIT_CONF_NOT_THERE);

    /* Someone else's file of that name (or gAudit's, if the register was
     * lost in a crash): never touched. */
    put(TARGET, "// the administrator's\n");
    CHECK_R(gaudit_automatic_updates_on(&env), GAUDIT_CONF_FOREIGN);
    CHECK_R(gaudit_automatic_updates_remove(&env), GAUDIT_CONF_FOREIGN);
    CHECK(strcmp(get(TARGET), "// the administrator's\n") == 0);
    remove(at(TARGET));

    /* A link in its place: not followed, what it points to untouched. */
    put("outside", "outside\n");
    CHECK(symlink(at("outside"), at(TARGET)) == 0);
    CHECK_R(gaudit_automatic_updates_on(&env), GAUDIT_CONF_FOREIGN);
    CHECK(strcmp(get("outside"), "outside\n") == 0);
    remove(at(TARGET));

    /* Without the program the setting would do nothing: not written. */
    rename(at("usr/bin/unattended-upgrade"), at("usr/bin/away"));
    CHECK_R(gaudit_automatic_updates_on(&env), GAUDIT_CONF_PRECONDITION);
    CHECK(!exists(TARGET));
    rename(at("usr/bin/away"), at("usr/bin/unattended-upgrade"));

    /* A folder others can write, or a link on the way: stop. */
    chmod(at("etc/apt/apt.conf.d"), 0777);
    CHECK_R(gaudit_automatic_updates_on(&env), GAUDIT_CONF_UNSAFE);
    CHECK(!exists(TARGET));
    chmod(at("etc/apt/apt.conf.d"), 0755);
    rename(at("etc/apt"), at("etc/real-apt"));
    CHECK(symlink("real-apt", at("etc/apt")) == 0);
    CHECK_R(gaudit_automatic_updates_on(&env), GAUDIT_CONF_UNSAFE);
    CHECK(!exists("etc/real-apt/apt.conf.d/52gaudit-automatic-updates"));
    remove(at("etc/apt"));
    rename(at("etc/real-apt"), at("etc/apt"));

    /* A damaged register: nothing is trusted, nothing written. */
    put("var/lib/gaudit/written", "not a register\n");
    CHECK_R(gaudit_automatic_updates_on(&env), GAUDIT_CONF_ERROR);
    CHECK(!exists(TARGET));
    put("var/lib/gaudit/written", "");
    CHECK_R(gaudit_automatic_updates_on(&env), GAUDIT_CONF_WRITTEN);

    /* Preconditions on other files, and names that are refused. */
    gaudit_conf_expect absent = { "etc/apt/apt.conf.d/20auto-upgrades", GAUDIT_EXPECT_ABSENT, NULL };
    char hex[65];
    const char *auto20 = "APT::Periodic::Unattended-Upgrade \"0\";\n";
    gaudit_sha256_hex(auto20, strlen(auto20), hex);
    gaudit_conf_expect same = { "etc/apt/apt.conf.d/20auto-upgrades", GAUDIT_EXPECT_DIGEST, hex };
    gaudit_conf_plan plan = { .path = "etc/apt/apt.conf.d/53gaudit-test", .template_id = "t",
                              .values = "v", .content = "x\n", .len = 2, .mode = 0644 };
    plan.expect = &absent;
    plan.n_expect = 1;
    CHECK_R(gaudit_conf_write(&env, &plan), GAUDIT_CONF_PRECONDITION);
    plan.expect = &same;
    CHECK_R(gaudit_conf_write(&env, &plan), GAUDIT_CONF_WRITTEN);
    put("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"1\";\n");
    plan.content = "y\n";
    CHECK_R(gaudit_conf_write(&env, &plan), GAUDIT_CONF_PRECONDITION);
    CHECK(strcmp(get("etc/apt/apt.conf.d/53gaudit-test"), "x\n") == 0);
    plan.n_expect = 0;
    const char *bad[] = { "../x", "etc/../x", "/etc/x", "etc/.hidden", "etc//x", "etc/x/", "etc/a b", "" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        plan.path = bad[i];
        CHECK_R(gaudit_conf_write(&env, &plan), GAUDIT_CONF_ERROR);
    }
    plan.path = "etc/apt/apt.conf.d/53gaudit-test";
    plan.mode = 0666;  /* never writable by others */
    CHECK_R(gaudit_conf_write(&env, &plan), GAUDIT_CONF_ERROR);
    plan.mode = 0644;
    plan.values = "Not Valid";
    CHECK_R(gaudit_conf_write(&env, &plan), GAUDIT_CONF_ERROR);

    /* Every account's Flatpak apps (fp-auto-system.h): written, changed to
     * another profile, the same again, recognized, removed, and never over
     * a file the program did not write. systemctl is not run here. */
    mkdir(at("etc/systemd"), 0755);
    mkdir(at("etc/systemd/system"), 0755);
    put("usr/bin/flatpak", "#!/bin/sh\n");
    gaudit_fp_auto_line fl;
    CHECK_R(gaudit_fp_auto_system_set(&env, GAUDIT_FP_AUTO_WEEKLY, NULL), GAUDIT_CONF_WRITTEN);
    CHECK(gaudit_fp_auto_find(base, base, &fl) == 0 && fl.system == 2 && strcmp(fl.system_profile, "weekly") == 0);
    CHECK_R(gaudit_fp_auto_system_set(&env, GAUDIT_FP_AUTO_DAILY, NULL), GAUDIT_CONF_WRITTEN);
    CHECK_R(gaudit_fp_auto_system_set(&env, GAUDIT_FP_AUTO_DAILY, NULL), GAUDIT_CONF_UNCHANGED);
    mkdir(at("etc/systemd/system/timers.target.wants"), 0755);
    CHECK(symlink("../" GAUDIT_FP_AUTO_TIMER, at("etc/systemd/system/timers.target.wants/" GAUDIT_FP_AUTO_TIMER)) == 0);
    CHECK(gaudit_fp_auto_find(base, base, &fl) == 0 && fl.system == 1 && strcmp(fl.system_profile, "daily") == 0);
    CHECK_R(gaudit_fp_auto_system_set(&env, -1, NULL), GAUDIT_CONF_REMOVED);
    CHECK(!exists("etc/systemd/system/" GAUDIT_FP_AUTO_TIMER) && !exists("etc/systemd/system/" GAUDIT_FP_AUTO_SERVICE));
    CHECK_R(gaudit_fp_auto_system_set(&env, -1, NULL), GAUDIT_CONF_NOT_THERE);
    put("etc/systemd/system/" GAUDIT_FP_AUTO_TIMER, "[Timer]\nOnCalendar=hourly\n");
    CHECK_R(gaudit_fp_auto_system_set(&env, GAUDIT_FP_AUTO_WEEKLY, NULL), GAUDIT_CONF_FOREIGN);
    CHECK(gaudit_fp_auto_find(base, base, &fl) == 0 && fl.system == 3 && fl.system_profile[0] == '\0');
    CHECK(strcmp(get("etc/systemd/system/" GAUDIT_FP_AUTO_TIMER), "[Timer]\nOnCalendar=hourly\n") == 0);

    /* The SSH server's brake (ssh-brake-set.h): the text is each profile's
     * own, recognized again; an sshd older than 9.8 (or not known) gets
     * nothing written, since it would refuse the file; and only a file of
     * the program's own is replaced or removed. */
    mkdir(at("etc/ssh"), 0755);
    mkdir(at("etc/ssh/sshd_config.d"), 0755);
    mkdir(at("usr/sbin"), 0755);
    mkdir(at("var/lib/dpkg"), 0755);
    put("usr/sbin/sshd", "#!/bin/sh\n");
    CHECK(gaudit_ssh_version(base) == 0 && gaudit_ssh_brake_find(base) == -1);
    CHECK_R(gaudit_ssh_brake_set(&env, GAUDIT_SSH_BRAKE_STANDARD, NULL), GAUDIT_CONF_PRECONDITION);
    put("var/lib/dpkg/status",
        "Package: openssh-client\nStatus: install ok installed\nVersion: 1:9.6p1-3\n\n"
        "Package: openssh-server\nStatus: install ok installed\nVersion: 1:8.9p1-3ubuntu0.1\n\n");
    CHECK(gaudit_ssh_version(base) == 809);
    CHECK_R(gaudit_ssh_brake_set(&env, GAUDIT_SSH_BRAKE_STANDARD, NULL), GAUDIT_CONF_PRECONDITION);
    CHECK(!exists("etc/ssh/sshd_config.d/10-gaudit-brake.conf"));
    put("var/lib/dpkg/status", "Package: openssh-server\nStatus: deinstall ok config-files\nVersion: 1:10.0p1-5\n\n");
    CHECK(gaudit_ssh_version(base) == 0);
    put("var/lib/dpkg/status", "Package: openssh-server\nStatus: install ok installed\nVersion: 1:10.0p1-5ubuntu5\n\n");
    CHECK(gaudit_ssh_version(base) == 1000);
    CHECK_R(gaudit_ssh_brake_set(&env, GAUDIT_SSH_BRAKE_STANDARD, NULL), GAUDIT_CONF_WRITTEN);
    CHECK(gaudit_ssh_brake_find(base) == GAUDIT_SSH_BRAKE_STANDARD);
    CHECK(strcmp(get("etc/ssh/sshd_config.d/10-gaudit-brake.conf"), gaudit_ssh_brake_text(GAUDIT_SSH_BRAKE_STANDARD)) == 0);
    CHECK_R(gaudit_ssh_brake_set(&env, GAUDIT_SSH_BRAKE_STANDARD, NULL), GAUDIT_CONF_UNCHANGED);
    CHECK_R(gaudit_ssh_brake_set(&env, GAUDIT_SSH_BRAKE_STRICT, NULL), GAUDIT_CONF_WRITTEN);
    CHECK(gaudit_ssh_brake_find(base) == GAUDIT_SSH_BRAKE_STRICT);
    /* The server reads them as the program's own reader does. */
    {
        char t[2048];
        snprintf(t, sizeof t, "%s", gaudit_ssh_brake_text(GAUDIT_SSH_BRAKE_STRICT));
        CHECK(strstr(t, "MaxAuthTries 3") != NULL && strstr(t, "PerSourcePenalties ") != NULL);
        CHECK(strstr(gaudit_ssh_brake_text(GAUDIT_SSH_BRAKE_STANDARD), "refuseconnection") == NULL);
    }
    CHECK_R(gaudit_ssh_brake_set(&env, -1, NULL), GAUDIT_CONF_REMOVED);
    CHECK(!exists("etc/ssh/sshd_config.d/10-gaudit-brake.conf") && gaudit_ssh_brake_find(base) == -1);
    CHECK_R(gaudit_ssh_brake_set(&env, -1, NULL), GAUDIT_CONF_NOT_THERE);
    /* A file of that name that is not the program's is left alone, also by remove. */
    put("etc/ssh/sshd_config.d/10-gaudit-brake.conf", "MaxAuthTries 1\n");
    CHECK(gaudit_ssh_brake_find(base) == -2);
    CHECK_R(gaudit_ssh_brake_set(&env, GAUDIT_SSH_BRAKE_STANDARD, NULL), GAUDIT_CONF_FOREIGN);
    CHECK_R(gaudit_ssh_brake_set(&env, -1, NULL), GAUDIT_CONF_FOREIGN);
    CHECK(strcmp(get("etc/ssh/sshd_config.d/10-gaudit-brake.conf"), "MaxAuthTries 1\n") == 0);
    CHECK(gaudit_ssh_brake_from_id("standard") == GAUDIT_SSH_BRAKE_STANDARD && gaudit_ssh_brake_from_id("../x") == -1);

    /* Symbolic links (gaudit-netguard's links in NetworkManager's
     * dispatcher folders): registered like files, never followed. */
    {
        const char *dl = "etc/NetworkManager/dispatcher.d/90-gaudit-netguard";
        const char *prog = "/usr/libexec/gaudit/gaudit-netguard";
        mkdir(at("etc/NetworkManager"), 0755);
        /* The folder must be there already. */
        CHECK_R(gaudit_conf_link(&env, dl, prog, "core.firewall.netguard", "on"),
                GAUDIT_CONF_PRECONDITION);
        mkdir(at("etc/NetworkManager/dispatcher.d"), 0755);
        CHECK_R(gaudit_conf_link(&env, dl, prog, "core.firewall.netguard", "on"), GAUDIT_CONF_WRITTEN);
        char t[256] = { 0 };
        CHECK(readlink(at(dl), t, sizeof t - 1) > 0 && strcmp(t, prog) == 0);
        CHECK(!exists("etc/NetworkManager/dispatcher.d/.gaudit-new.90-gaudit-netguard"));
        CHECK(gaudit_conf_owned(&env, dl, NULL, NULL) == 1);
        CHECK_R(gaudit_conf_link(&env, dl, prog, "core.firewall.netguard", "on"), GAUDIT_CONF_UNCHANGED);
        /* Its own link, pointed elsewhere by the program: replaced. */
        CHECK_R(gaudit_conf_link(&env, dl, "/usr/local/libexec/gaudit/gaudit-netguard",
                                 "core.firewall.netguard", "on"), GAUDIT_CONF_WRITTEN);
        CHECK(readlink(at(dl), t, sizeof t - 1) > 0);
        /* Pointed elsewhere by someone else: edited, left alone, not removed. */
        unlink(at(dl));
        CHECK(symlink("/bin/sh", at(dl)) == 0);
        CHECK(gaudit_conf_owned(&env, dl, NULL, NULL) == 0);
        CHECK_R(gaudit_conf_link(&env, dl, prog, "core.firewall.netguard", "on"), GAUDIT_CONF_EDITED);
        CHECK_R(gaudit_conf_remove(&env, dl), GAUDIT_CONF_EDITED);
        memset(t, 0, sizeof t);
        CHECK(readlink(at(dl), t, sizeof t - 1) > 0 && strcmp(t, "/bin/sh") == 0);
        /* Put back as the program made it: removed, and gone from the register. */
        unlink(at(dl));
        CHECK(symlink("/usr/local/libexec/gaudit/gaudit-netguard", at(dl)) == 0);
        CHECK_R(gaudit_conf_remove(&env, dl), GAUDIT_CONF_REMOVED);
        CHECK(!exists(dl));
        CHECK(strstr(get("var/lib/gaudit/written"), dl) == NULL);
        CHECK_R(gaudit_conf_remove(&env, dl), GAUDIT_CONF_NOT_THERE);
        /* A link nobody registered, a file, a folder: foreign. */
        CHECK(symlink(prog, at(dl)) == 0);
        CHECK_R(gaudit_conf_link(&env, dl, prog, "core.firewall.netguard", "on"), GAUDIT_CONF_FOREIGN);
        CHECK_R(gaudit_conf_remove(&env, dl), GAUDIT_CONF_FOREIGN);
        CHECK(exists(dl));
        unlink(at(dl));
        put(dl, "#!/bin/sh\n");
        CHECK_R(gaudit_conf_link(&env, dl, prog, "core.firewall.netguard", "on"), GAUDIT_CONF_FOREIGN);
        unlink(at(dl));
        /* A link whose target no plan could name is foreign, not ours. */
        CHECK(symlink("../../usr/bin/x", at(dl)) == 0);
        CHECK_R(gaudit_conf_link(&env, dl, prog, "core.firewall.netguard", "on"), GAUDIT_CONF_FOREIGN);
        unlink(at(dl));
        /* Targets and paths are checked. */
        CHECK_R(gaudit_conf_link(&env, dl, "relative/x", "core.firewall.netguard", "on"), GAUDIT_CONF_ERROR);
        CHECK_R(gaudit_conf_link(&env, dl, "/usr/../bin/sh", "core.firewall.netguard", "on"), GAUDIT_CONF_ERROR);
        CHECK_R(gaudit_conf_link(&env, dl, "/a b", "core.firewall.netguard", "on"), GAUDIT_CONF_ERROR);
        CHECK_R(gaudit_conf_link(&env, "etc/../x", prog, "core.firewall.netguard", "on"), GAUDIT_CONF_ERROR);
        /* Never written through a link on the way. */
        CHECK(symlink(at("etc/NetworkManager/dispatcher.d"), at("etc/NetworkManager/linked")) == 0);
        CHECK_R(gaudit_conf_link(&env, "etc/NetworkManager/linked/90-gaudit-netguard", prog,
                                 "core.firewall.netguard", "on"), GAUDIT_CONF_UNSAFE);
        CHECK(!exists(dl));
        /* A folder others can write: unsafe. */
        chmod(at("etc/NetworkManager/dispatcher.d"), 0777);
        CHECK_R(gaudit_conf_link(&env, dl, prog, "core.firewall.netguard", "on"), GAUDIT_CONF_UNSAFE);
        chmod(at("etc/NetworkManager/dispatcher.d"), 0755);
        /* Back to safe: written, and removed again. */
        CHECK_R(gaudit_conf_link(&env, dl, prog, "core.firewall.netguard", "on"), GAUDIT_CONF_WRITTEN);
        CHECK_R(gaudit_conf_remove(&env, dl), GAUDIT_CONF_REMOVED);
    }

    /* gaudit-netguard switched on and off (netguard-set.h). */
    {
        const char *prog = "/usr/libexec/gaudit/gaudit-netguard";
        mkdir(at("etc/systemd"), 0755);
        mkdir(at("etc/systemd/system"), 0755);
        mkdir(at("etc/NetworkManager/dispatcher.d/pre-up.d"), 0755);
        mkdir(at("etc/NetworkManager/dispatcher.d/pre-down.d"), 0755);
        mkdir(at("usr/sbin"), 0755);
        mkdir(at("usr/libexec"), 0755);
        mkdir(at("usr/libexec/gaudit"), 0755);
        /* Without the program, nothing is written. */
        put("usr/sbin/nft", "");
        CHECK_R(gaudit_ng_set(&env, 1, prog, NULL, NULL), GAUDIT_CONF_PRECONDITION);
        CHECK(!exists("etc/systemd/system/gaudit-netguard-boot.service"));
        CHECK(!exists("etc/NetworkManager/dispatcher.d/90-gaudit-netguard"));
        put("usr/libexec/gaudit/gaudit-netguard", "");
        /* Not a plain absolute path. */
        CHECK_R(gaudit_ng_set(&env, 1, "gaudit-netguard", NULL, NULL), GAUDIT_CONF_ERROR);

        CHECK_R(gaudit_ng_set(&env, 1, prog, NULL, NULL), GAUDIT_CONF_WRITTEN);
        CHECK(get("etc/gaudit/places") != NULL && get("etc/gaudit/places")[0] == '\0');
        struct stat ls;
        CHECK(stat(at("etc/gaudit/places"), &ls) == 0 && (ls.st_mode & 07777) == 0600);
        CHECK(stat(at("etc/gaudit/places.public"), &ls) == 0 && (ls.st_mode & 07777) == 0644);
        CHECK(get("etc/gaudit/places.public") != NULL && get("etc/gaudit/places.public")[0] == '\0');
        CHECK(stat(at("etc/gaudit"), &ls) == 0 && (ls.st_mode & 07777) == 0755);
        CHECK(get("etc/systemd/system/gaudit-netguard-boot.service") != NULL
              && strstr(get("etc/systemd/system/gaudit-netguard-boot.service"),
                        "ExecStart=/usr/libexec/gaudit/gaudit-netguard boot\n") != NULL);
        CHECK(exists("etc/systemd/system/gaudit-netguard-sleep.service"));
        CHECK(exists("etc/systemd/system/gaudit-netguard-wake.service"));
        char t[256] = { 0 };
        CHECK(readlink(at("etc/NetworkManager/dispatcher.d/90-gaudit-netguard"), t, sizeof t - 1) > 0
              && strcmp(t, prog) == 0);
        CHECK(exists("etc/NetworkManager/dispatcher.d/pre-up.d/90-gaudit-netguard"));
        CHECK(exists("etc/NetworkManager/dispatcher.d/pre-down.d/90-gaudit-netguard"));
        CHECK_R(gaudit_ng_set(&env, 1, prog, NULL, NULL), GAUDIT_CONF_UNCHANGED);

        /* A place added later (through the register) is kept by switching on again. */
        const char *line = "(place (id \"a3f9c2d1\") (home 1) (open 1) (medium 2) (added 5) (gateway \"10.0.0.138\") "
                           "(mac \"00:00:5e:00:53:27\") (range \"10.0.0.0/24\") (ssid \"\"))\n";
        gaudit_conf_plan lp = { .path = GAUDIT_NG_LIST_PATH, .template_id = GAUDIT_NG_LIST_TEMPLATE,
                                .values = "list", .content = line, .len = strlen(line), .mode = 0600 };
        CHECK_R(gaudit_conf_write(&env, &lp), GAUDIT_CONF_WRITTEN);
        CHECK_R(gaudit_ng_set(&env, 1, prog, NULL, NULL), GAUDIT_CONF_UNCHANGED);
        CHECK(strcmp(get("etc/gaudit/places"), line) == 0);

        /* Off: everything the program wrote goes, and its folder. */
        mkdir(at("run"), 0755);
        mkdir(at("run/gaudit"), 0755);
        put("run/gaudit/netguard", "(netguard (ok 1) (open 0))\n");
        CHECK_R(gaudit_ng_set(&env, 0, NULL, NULL, NULL), GAUDIT_CONF_REMOVED);
        CHECK(!exists("etc/gaudit/places") && !exists("etc/gaudit/places.public") && !exists("etc/gaudit"));
        CHECK(!exists("etc/systemd/system/gaudit-netguard-boot.service"));
        CHECK(!exists("etc/systemd/system/gaudit-netguard-wake.service"));
        CHECK(!exists("etc/NetworkManager/dispatcher.d/90-gaudit-netguard"));
        CHECK(!exists("etc/NetworkManager/dispatcher.d/pre-up.d/90-gaudit-netguard"));
        CHECK(!exists("run/gaudit/netguard") && !exists("run/gaudit"));
        CHECK(strstr(get("var/lib/gaudit/written"), "netguard") == NULL);
        CHECK(strstr(get("var/lib/gaudit/written"), "places") == NULL);
        /* Off once more leaves what was set aside for undoing the first. */
        CHECK_R(gaudit_ng_set(&env, 0, NULL, NULL, NULL), GAUDIT_CONF_NOT_THERE);

        /* Undone: the places are back, byte for byte, and what was set
         * aside is gone, so it cannot be done twice. */
        CHECK(stat(at("run/gaudit-undo"), &ls) == 0 && (ls.st_mode & 07777) == 0700);
        CHECK(stat(at("run/gaudit-undo/places"), &ls) == 0 && (ls.st_mode & 07777) == 0600);
        CHECK_R(gaudit_ng_set(&env, GAUDIT_NG_SET_RESTORE, prog, NULL, NULL), GAUDIT_CONF_WRITTEN);
        CHECK(get("etc/gaudit/places") != NULL && strcmp(get("etc/gaudit/places"), line) == 0);
        CHECK(stat(at("etc/gaudit/places"), &ls) == 0 && (ls.st_mode & 07777) == 0600);
        CHECK(stat(at("etc/gaudit/places.public"), &ls) == 0 && (ls.st_mode & 07777) == 0644);
        CHECK(exists("etc/systemd/system/gaudit-netguard-boot.service") && !exists("run/gaudit-undo"));
        CHECK_R(gaudit_ng_set(&env, 0, NULL, NULL, NULL), GAUDIT_CONF_REMOVED);
        /* Switched on without them: an empty list, and no undo after. */
        CHECK_R(gaudit_ng_set(&env, 1, prog, NULL, NULL), GAUDIT_CONF_WRITTEN);
        CHECK(get("etc/gaudit/places")[0] == '\0' && !exists("run/gaudit-undo"));
        CHECK_R(gaudit_ng_set(&env, 0, NULL, NULL, NULL), GAUDIT_CONF_REMOVED);
        /* Not root's alone, or gone: nothing is written. */
        chmod(at("run/gaudit-undo/places"), 0666);
        CHECK_R(gaudit_ng_set(&env, GAUDIT_NG_SET_RESTORE, prog, NULL, NULL), GAUDIT_CONF_PRECONDITION);
        unlink(at("run/gaudit-undo/places"));
        CHECK_R(gaudit_ng_set(&env, GAUDIT_NG_SET_RESTORE, prog, NULL, NULL), GAUDIT_CONF_PRECONDITION);
        CHECK(!exists("etc/gaudit/places") && !exists("etc/systemd/system/gaudit-netguard-boot.service"));

        /* A unit of that name that is not the program's: switching on stops
         * there, and off removes what it did write and leaves that unit. */
        put("etc/systemd/system/gaudit-netguard-sleep.service", "[Unit]\n");
        CHECK_R(gaudit_ng_set(&env, 1, prog, NULL, NULL), GAUDIT_CONF_FOREIGN);
        CHECK(!exists("etc/NetworkManager/dispatcher.d/90-gaudit-netguard"));
        CHECK_R(gaudit_ng_set(&env, 0, NULL, NULL, NULL), GAUDIT_CONF_FOREIGN);
        CHECK(strcmp(get("etc/systemd/system/gaudit-netguard-sleep.service"), "[Unit]\n") == 0);
        CHECK(!exists("etc/systemd/system/gaudit-netguard-boot.service"));
        CHECK(!exists("etc/gaudit"));
        unlink(at("etc/systemd/system/gaudit-netguard-sleep.service"));
    }

    /* The disks for secondary copies kept from the account (xs-set.h). */
    {
        const char *prog = "/usr/libexec/gaudit/gaudit-xs-writer";
        uid_t me = 1000;
        mkdir(at("etc/polkit-1"), 0755);
        mkdir(at("etc/polkit-1/rules.d"), 0755);
        mkdir(at("etc/udev"), 0755);
        mkdir(at("etc/udev/rules.d"), 0755);
        /* Without the program, nothing is written. */
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, me, "1234-ABCD", prog, NULL, NULL), GAUDIT_CONF_PRECONDITION);
        CHECK(!exists("etc/polkit-1/rules.d/49-gaudit-xs.rules"));
        put("usr/libexec/gaudit/gaudit-xs-writer", "");
        /* Never for root, never a UUID that is not one, never a path that is not plain. */
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, 0, "1234-ABCD", prog, NULL, NULL), GAUDIT_CONF_ERROR);
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, me, "../sda", prog, NULL, NULL), GAUDIT_CONF_ERROR);
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, me, "1234-ABCD", "gaudit-xs-writer", NULL, NULL),
                GAUDIT_CONF_ERROR);
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_REMOVE, me, "1234-ABCD", prog, NULL, NULL), GAUDIT_CONF_NOT_THERE);

        /* The first disk switches it all on. */
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, me, "1234-ABCD", prog, NULL, NULL), GAUDIT_CONF_WRITTEN);
        CHECK(strcmp(get("etc/gaudit/xs-disks"), "gaudit-xs-disks 1\nuid 1000\ndisk 1234-ABCD\n") == 0);
        struct stat xs;
        CHECK(stat(at("etc/gaudit/xs-disks"), &xs) == 0 && (xs.st_mode & 07777) == 0600);
        CHECK(strstr(get("etc/polkit-1/rules.d/49-gaudit-xs.rules"), "var disks = [\"1234-abcd\"];\n") != NULL);
        CHECK(strstr(get("etc/udev/rules.d/90-gaudit-xs.rules"),
                     "ENV{ID_FS_UUID}==\"1234-ABCD\", ENV{UDISKS_IGNORE}=\"1\", ENV{UDISKS_AUTO}=\"0\"\n") != NULL);
        CHECK(strstr(get("etc/systemd/system/gaudit-xs-writer.socket"), "SocketUser=1000\nSocketMode=0600\n") != NULL);
        CHECK(strstr(get("etc/systemd/system/gaudit-xs-writer@.service"), "ExecStart=" "/usr/libexec/gaudit/gaudit-xs-writer\n") != NULL);
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, me, "1234-ABCD", prog, NULL, NULL), GAUDIT_CONF_UNCHANGED);
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, me, "1234-abcd", prog, NULL, NULL), GAUDIT_CONF_UNCHANGED);
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, me, "0f3c9a1e-5b2d", prog, NULL, NULL), GAUDIT_CONF_WRITTEN);
        CHECK(strstr(get("etc/polkit-1/rules.d/49-gaudit-xs.rules"), "[\"1234-abcd\", \"0f3c9a1e-5b2d\"]") != NULL);
        /* Another account cannot add to them, nor take one away. */
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, 1001, "AAAA-BBBB", prog, NULL, NULL), GAUDIT_CONF_PRECONDITION);
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_REMOVE, 1001, "1234-ABCD", prog, NULL, NULL), GAUDIT_CONF_PRECONDITION);
        /* Removed: the rules follow; the last one leaves an empty list. */
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_REMOVE, me, "1234-abcd", prog, NULL, NULL), GAUDIT_CONF_WRITTEN);
        CHECK(strstr(get("etc/polkit-1/rules.d/49-gaudit-xs.rules"), "[\"0f3c9a1e-5b2d\"]") != NULL);
        CHECK(strstr(get("etc/udev/rules.d/90-gaudit-xs.rules"), "1234-ABCD") == NULL);
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_REMOVE, me, "0f3c9a1e-5b2d", prog, NULL, NULL), GAUDIT_CONF_WRITTEN);
        CHECK(strcmp(get("etc/gaudit/xs-disks"), "gaudit-xs-disks 1\nuid 1000\n") == 0);
        CHECK(strstr(get("etc/polkit-1/rules.d/49-gaudit-xs.rules"), "var disks = [];\n") != NULL);
        /* A list changed by hand is not the program's any longer. */
        put("etc/gaudit/xs-disks", "gaudit-xs-disks 1\nuid 1001\n");
        chmod(at("etc/gaudit/xs-disks"), 0600);
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, me, "1234-ABCD", prog, NULL, NULL), GAUDIT_CONF_FOREIGN);
        /* Off removes what it wrote, and leaves what it did not. */
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_OFF, 0, NULL, NULL, NULL, NULL), GAUDIT_CONF_EDITED);
        CHECK(exists("etc/gaudit/xs-disks"));
        CHECK(!exists("etc/polkit-1/rules.d/49-gaudit-xs.rules") && !exists("etc/udev/rules.d/90-gaudit-xs.rules"));
        CHECK(!exists("etc/systemd/system/gaudit-xs-writer.socket"));
        CHECK(!exists("etc/systemd/system/gaudit-xs-writer@.service"));
        unlink(at("etc/gaudit/xs-disks"));
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, me, "1234-ABCD", prog, NULL, NULL), GAUDIT_CONF_WRITTEN);
        CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_OFF, 0, NULL, NULL, NULL, NULL), GAUDIT_CONF_REMOVED);
        CHECK(!exists("etc/gaudit"));

        /* The copies for the cloud kept by root: on with no disk, its line
         * on root's list, its folders, the uploader's setup and units; the
         * writer able to write there; off again, the folder and container
         * kept. */
        {
            const char *up = "/usr/libexec/gaudit/gaudit-xs-upload";
            CHECK_R(gaudit_xs_box(&env, me, 2, "jotta:gaudit-copies", prog, up, NULL), GAUDIT_CONF_PRECONDITION);
            /* Refused for want of the uploader: nothing made or written. */
            CHECK(!exists("etc/gaudit/xs-disks") && !exists("var/backups/gaudit") && !exists("var/lib/gaudit-xs-public"));
            CHECK(!exists("etc/systemd/system/gaudit-xs-writer@.service"));
            put("usr/libexec/gaudit/gaudit-xs-upload", "");
            CHECK_R(gaudit_xs_box(&env, me, 2, "jotta:", prog, up, NULL), GAUDIT_CONF_ERROR);
            CHECK_R(gaudit_xs_box(&env, me, 5, "jotta:x", prog, up, NULL), GAUDIT_CONF_ERROR);
            CHECK_R(gaudit_xs_box(&env, 0, 2, "jotta:x", prog, up, NULL), GAUDIT_CONF_ERROR);
            /* Off while it is not on: nothing of it there, nothing wrong. */
            gaudit_conf_result none = gaudit_xs_box(&env, me, 0, NULL, prog, up, NULL);
            CHECK(none == GAUDIT_CONF_NOT_THERE || none == GAUDIT_CONF_REMOVED);
            CHECK(!exists("etc/gaudit/xs-upload"));
            CHECK_R(gaudit_xs_box(&env, me, 2, "jotta:gaudit-copies", prog, up, NULL), GAUDIT_CONF_WRITTEN);
            CHECK(strcmp(get("etc/gaudit/xs-disks"), "gaudit-xs-disks 1\nuid 1000\nbox 2 /var/backups/gaudit\n") == 0);
            CHECK(strcmp(get("etc/gaudit/xs-upload"), "gaudit-xs-upload 1\nremote jotta:gaudit-copies\n") == 0);
            struct stat bs;
            CHECK(stat(at("etc/gaudit/xs-upload"), &bs) == 0 && (bs.st_mode & 07777) == 0600);
            CHECK(stat(at("var/backups/gaudit"), &bs) == 0 && S_ISDIR(bs.st_mode) && (bs.st_mode & 07777) == 0700);
            CHECK(stat(at("var/lib/gaudit-xs-public"), &bs) == 0 && (bs.st_mode & 07777) == 0755);
            CHECK(strstr(get("etc/systemd/system/gaudit-xs-writer@.service"),
                         "ReadWritePaths=/var/backups/gaudit /var/lib/gaudit-xs-public\n") != NULL);
            CHECK(strstr(get("etc/systemd/system/gaudit-xs-writer@.service"), " CAP_LINUX_IMMUTABLE\n") != NULL);
            CHECK(strstr(get("etc/systemd/system/gaudit-xs-upload.service"), "ExecStart=/usr/libexec/gaudit/gaudit-xs-upload\n") != NULL);
            CHECK(strstr(get("etc/systemd/system/gaudit-xs-upload.path"), "PathChanged=/var/lib/gaudit-xs-public/box\n") != NULL);
            /* Another account's: refused. */
            CHECK_R(gaudit_xs_box(&env, 1001, 2, "jotta:x", prog, up, NULL), GAUDIT_CONF_PRECONDITION);

            /* The pool, changed at the user's word: how many root keeps, a
             * copy marked to go at the next, taken back, and one taken out
             * of the container now, its status written anew. */
            {
                mkdir(at("var/backups/gaudit/staging"), 0700);
                mkdir(at("var/backups/gaudit/staging/c-1"), 0700);
                mkdir(at("var/backups/gaudit/staging/c-2"), 0700);
                put("var/backups/gaudit/staging/c-1/part-0000.zst.age", "one");
                put("var/backups/gaudit/staging/c-1/manifest", "m1");
                put("var/backups/gaudit/staging/c-2/part-0000.zst.age", "two");
                put("var/backups/gaudit/staging/c-2/manifest", "m2");
                char *staging = strdup(at("var/backups/gaudit/staging")), *boxdir = strdup(at("var/backups/gaudit")),
                     *status = strdup(at("var/lib/gaudit-xs-public/box"));
                int top = open(staging, O_RDONLY | O_DIRECTORY);
                CHECK(xs_box_take(top, "c-1", boxdir, 2, NULL, 0, status) == 0);
                CHECK(xs_box_take(top, "c-2", boxdir, 2, NULL, 0, status) == 0);
                close(top);
                CHECK_R(gaudit_xs_box_pool(&env, me, GAUDIT_XS_POOL_KEEP, NULL, 3, prog), GAUDIT_CONF_WRITTEN);
                CHECK(strstr(get("etc/gaudit/xs-disks"), "box 3 /var/backups/gaudit\n") != NULL);
                CHECK_R(gaudit_xs_box_pool(&env, me, GAUDIT_XS_POOL_MARK, "c-1", 2, prog), GAUDIT_CONF_WRITTEN);
                CHECK(strstr(get("etc/gaudit/xs-disks"), "box 2 /var/backups/gaudit\ndrop c-1\n") != NULL);
                CHECK_R(gaudit_xs_box_pool(&env, me, GAUDIT_XS_POOL_UNMARK, "c-1", 3, prog), GAUDIT_CONF_WRITTEN);
                CHECK(strstr(get("etc/gaudit/xs-disks"), "drop") == NULL);
                CHECK_R(gaudit_xs_box_pool(&env, me, GAUDIT_XS_POOL_MARK, "c-1", 2, prog), GAUDIT_CONF_WRITTEN);
                CHECK_R(gaudit_xs_box_pool(&env, me, GAUDIT_XS_POOL_DELETE, "c-1", 2, prog), GAUDIT_CONF_REMOVED);
                CHECK(strstr(get("etc/gaudit/xs-disks"), "drop") == NULL);
                CHECK(strstr(get("var/lib/gaudit-xs-public/box"), "copy c-1 ") == NULL
                      && strstr(get("var/lib/gaudit-xs-public/box"), "copy c-2 ") != NULL);
                CHECK_R(gaudit_xs_box_pool(&env, me, GAUDIT_XS_POOL_DELETE, "c-1", 2, prog), GAUDIT_CONF_NOT_THERE);
                /* Refused: a name not a copy's, a number out of range, another account. */
                CHECK_R(gaudit_xs_box_pool(&env, me, GAUDIT_XS_POOL_DELETE, "../c-2", 2, prog), GAUDIT_CONF_ERROR);
                CHECK_R(gaudit_xs_box_pool(&env, me, GAUDIT_XS_POOL_KEEP, NULL, 5, prog), GAUDIT_CONF_ERROR);
                CHECK_R(gaudit_xs_box_pool(&env, 1001, GAUDIT_XS_POOL_KEEP, NULL, 2, prog), GAUDIT_CONF_PRECONDITION);
                /* The uploader, while the copies are moved: only the account's,
                 * nothing run in the tests. */
                CHECK_R(gaudit_xs_box_upload(&env, me, GAUDIT_XS_UPLOAD_PAUSE, NULL, NULL), GAUDIT_CONF_WRITTEN);
                CHECK_R(gaudit_xs_box_upload(&env, me, GAUDIT_XS_UPLOAD_RESUME, NULL, NULL), GAUDIT_CONF_WRITTEN);
                CHECK_R(gaudit_xs_box_upload(&env, me, GAUDIT_XS_UPLOAD_PURGE, NULL, NULL), GAUDIT_CONF_WRITTEN);
                CHECK_R(gaudit_xs_box_upload(&env, 1001, GAUDIT_XS_UPLOAD_PAUSE, NULL, NULL), GAUDIT_CONF_PRECONDITION);
                CHECK_R(gaudit_xs_box_upload(&env, me, GAUDIT_XS_UPLOAD_PURGE, "relative/up", NULL), GAUDIT_CONF_ERROR);
                /* Root's pool, readable by all, follows the list. */
                CHECK(strcmp(get("var/lib/gaudit-xs-public/pool"), "gaudit-xs-pool 1\nkeep 2\nremote jotta:gaudit-copies\n") == 0);
                CHECK_R(gaudit_xs_box_pool(&env, me, GAUDIT_XS_POOL_MARK, "c-2", 1, prog), GAUDIT_CONF_WRITTEN);
                CHECK(strcmp(get("var/lib/gaudit-xs-public/pool"), "gaudit-xs-pool 1\nkeep 1\ndrop c-2\nremote jotta:gaudit-copies\n") == 0);
                /* Put in line with the user's pool at once: keep and exactly these. */
                const char *no_drops[] = { NULL };
                CHECK_R(gaudit_xs_box_pool_set(&env, me, 3, no_drops, 0, prog), GAUDIT_CONF_WRITTEN);
                CHECK(strstr(get("etc/gaudit/xs-disks"), "box 3 /var/backups/gaudit\n") != NULL
                      && strstr(get("etc/gaudit/xs-disks"), "drop") == NULL);
                CHECK(strcmp(get("var/lib/gaudit-xs-public/pool"), "gaudit-xs-pool 1\nkeep 3\nremote jotta:gaudit-copies\n") == 0);
                const char *two[] = { "c-2", "c-9" };
                CHECK_R(gaudit_xs_box_pool_set(&env, me, 2, two, 2, prog), GAUDIT_CONF_WRITTEN);
                /* One not in the container is no copy to drop: left out. */
                CHECK(strstr(get("etc/gaudit/xs-disks"), "box 2 /var/backups/gaudit\ndrop c-2\n") != NULL
                      && strstr(get("etc/gaudit/xs-disks"), "c-9") == NULL);
                /* The writer took c-2 out at a copy: its line goes at the next change. */
                CHECK(xs_box_remove(boxdir, "c-2", status) == 0);
                CHECK(strstr(get("etc/gaudit/xs-disks"), "drop c-2\n") != NULL);
                CHECK_R(gaudit_xs_box_pool(&env, me, GAUDIT_XS_POOL_KEEP, NULL, 2, prog), GAUDIT_CONF_WRITTEN);
                CHECK(strstr(get("etc/gaudit/xs-disks"), "drop") == NULL);
                CHECK(strcmp(get("var/lib/gaudit-xs-public/pool"), "gaudit-xs-pool 1\nkeep 2\nremote jotta:gaudit-copies\n") == 0);
                const char *twice[] = { "c-2", "c-2" };
                CHECK_R(gaudit_xs_box_pool_set(&env, me, 2, twice, 2, prog), GAUDIT_CONF_ERROR);
                const char *badname[] = { "../c" };
                CHECK_R(gaudit_xs_box_pool_set(&env, me, 2, badname, 1, prog), GAUDIT_CONF_ERROR);
                CHECK_R(gaudit_xs_box_pool_set(&env, me, 2, no_drops, 0, prog), GAUDIT_CONF_UNCHANGED);
                free(staging);
                free(boxdir);
                free(status);
                unlink(at("var/backups/gaudit/copies.tar"));
            }
            /* A disk added keeps the container's line, and the writer its access. */
            CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_ADD, me, "1234-ABCD", prog, NULL, NULL), GAUDIT_CONF_WRITTEN);
            CHECK(strcmp(get("etc/gaudit/xs-disks"),
                         "gaudit-xs-disks 1\nuid 1000\ndisk 1234-ABCD\nbox 2 /var/backups/gaudit\n") == 0);
            CHECK(strstr(get("etc/systemd/system/gaudit-xs-writer@.service"), "ReadWritePaths=/var/backups/gaudit") != NULL);
            /* Off: the uploader gone, the disk and its writer kept, the folder kept. */
            put("var/backups/gaudit/copies.tar", "x");
            gaudit_conf_result off = gaudit_xs_box(&env, me, 0, NULL, prog, up, NULL);
            if (off != GAUDIT_CONF_WRITTEN && off != GAUDIT_CONF_REMOVED)
                fprintf(stderr, "box off: %s\n", gaudit_conf_result_name(off));
            CHECK(off == GAUDIT_CONF_WRITTEN || off == GAUDIT_CONF_REMOVED);
            CHECK(!exists("etc/gaudit/xs-upload") && !exists("etc/systemd/system/gaudit-xs-upload.path"));
            CHECK(!exists("var/lib/gaudit-xs-public/pool"));
            CHECK(strcmp(get("etc/gaudit/xs-disks"), "gaudit-xs-disks 1\nuid 1000\ndisk 1234-ABCD\n") == 0);
            CHECK(strstr(get("etc/systemd/system/gaudit-xs-writer@.service"), "ReadWritePaths") == NULL);
            CHECK(exists("var/backups/gaudit/copies.tar"));
            CHECK_R(gaudit_xs_set(&env, GAUDIT_XS_SET_OFF, 0, NULL, NULL, NULL, NULL), GAUDIT_CONF_REMOVED);
        }

        /* The texts refuse what they must. */
        char text[256];
        const char *quoted[] = { "1234\"); polkit" };
        CHECK(gaudit_xs_polkit_text(quoted, 1, text, sizeof text) == -1);
        CHECK(gaudit_xs_udev_text(quoted, 1, text, sizeof text) == -1);
        CHECK(gaudit_xs_socket_text(0, text, sizeof text) == -1);
        CHECK(gaudit_xs_service_text("/usr/lib exec/x", NULL, text, sizeof text) == -1);
        CHECK(gaudit_xs_service_text("/usr/x", "/var/backups/ga udit", text, sizeof text) == -1);
    }

    nftw(base, rm_one, 16, FTW_DEPTH | FTW_PHYS);
    if (failures == 0)
        puts("conf-write: all checks passed");
    return failures == 0 ? 0 : 1;
}
