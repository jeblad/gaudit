# SPDX-License-Identifier: GPL-3.0-only
# Targeted, hand-written tests (no framework).

add_executable(test_model test_model.c)
target_link_libraries(test_model PRIVATE gaudit_model)
add_test(NAME model COMMAND test_model)


add_executable(test_apt_conf test_apt_conf.c)
target_include_directories(test_apt_conf PRIVATE ${PROJECT_SOURCE_DIR}/src/backend/debian)
target_compile_definitions(test_apt_conf PRIVATE
  GAUDIT_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
target_link_libraries(test_apt_conf PRIVATE gaudit_backend)
add_test(NAME apt-conf COMMAND test_apt_conf)

add_executable(test_dpkg test_dpkg.c)
target_include_directories(test_dpkg PRIVATE ${PROJECT_SOURCE_DIR}/src/backend/debian)
target_compile_definitions(test_dpkg PRIVATE _GNU_SOURCE
  GAUDIT_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data"
  GAUDIT_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}/tmp")
target_link_libraries(test_dpkg PRIVATE gaudit_backend PkgConfig::COMPRESSION)
add_test(NAME dpkg COMMAND test_dpkg)

add_executable(test_collector test_collector.c)
target_include_directories(test_collector PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_compile_definitions(test_collector PRIVATE _GNU_SOURCE
  GAUDIT_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
target_link_libraries(test_collector PRIVATE gaudit_backend)
add_test(NAME collector COMMAND test_collector)

add_executable(test_os_release test_os_release.c)
target_include_directories(test_os_release PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_compile_definitions(test_os_release PRIVATE
  GAUDIT_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
target_link_libraries(test_os_release PRIVATE gaudit_backend)
add_test(NAME os-release COMMAND test_os_release)

add_executable(test_package_systems test_package_systems.c)
target_compile_definitions(test_package_systems PRIVATE
  GAUDIT_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
target_link_libraries(test_package_systems PRIVATE gaudit_backend)
add_test(NAME package-systems COMMAND test_package_systems)


add_executable(test_fedora test_fedora.c)
target_include_directories(test_fedora PRIVATE ${PROJECT_SOURCE_DIR}/src/backend/fedora)
target_compile_definitions(test_fedora PRIVATE _GNU_SOURCE
  GAUDIT_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}/tmp")
target_link_libraries(test_fedora PRIVATE gaudit_backend)
add_test(NAME fedora COMMAND test_fedora)

add_executable(test_dnf test_dnf.c)
target_include_directories(test_dnf PRIVATE ${PROJECT_SOURCE_DIR}/src/backend/fedora)
target_compile_definitions(test_dnf PRIVATE
  GAUDIT_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
target_link_libraries(test_dnf PRIVATE gaudit_backend)
add_test(NAME dnf COMMAND test_dnf)

add_executable(test_apt_sources test_apt_sources.c)
target_include_directories(test_apt_sources PRIVATE ${PROJECT_SOURCE_DIR}/src/backend/debian)
target_compile_definitions(test_apt_sources PRIVATE
  GAUDIT_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
target_link_libraries(test_apt_sources PRIVATE gaudit_backend)
add_test(NAME apt-sources COMMAND test_apt_sources)

add_executable(test_pacman test_pacman.c)
target_include_directories(test_pacman PRIVATE ${PROJECT_SOURCE_DIR}/src/backend/arch)
target_compile_definitions(test_pacman PRIVATE _GNU_SOURCE
  GAUDIT_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data"
  GAUDIT_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}/tmp")
target_link_libraries(test_pacman PRIVATE gaudit_backend)
add_test(NAME pacman COMMAND test_pacman)

add_executable(test_probe_io test_probe_io.c)
target_link_libraries(test_probe_io PRIVATE gaudit_probe)
add_test(NAME pipe-io COMMAND test_probe_io)

add_executable(test_look_for test_look_for.c)
target_link_libraries(test_look_for PRIVATE gaudit_backend)
add_test(NAME look-for COMMAND test_look_for)

add_executable(test_secrets_io test_secrets_io.c)
target_link_libraries(test_secrets_io PRIVATE gaudit_probe)
add_test(NAME secrets-io COMMAND test_secrets_io)

add_executable(test_pf_prints test_pf_prints.c)
target_link_libraries(test_pf_prints PRIVATE gaudit_pf_prints)
add_test(NAME pf-prints COMMAND test_pf_prints)

add_executable(test_pf_schedule test_pf_schedule.c)
target_link_libraries(test_pf_schedule PRIVATE gaudit_backend)
add_test(NAME pf-schedule COMMAND test_pf_schedule)

# The plugin's collection, compiled in from the orchestrator's mode.
add_executable(test_secrets_collect test_secrets_collect.c
               ${PROJECT_SOURCE_DIR}/src/plugins/private-files/orchestrator/secrets.c)
target_compile_definitions(test_secrets_collect PRIVATE _GNU_SOURCE)
target_include_directories(test_secrets_collect PRIVATE
                           ${PROJECT_SOURCE_DIR}/src/plugins/private-files/orchestrator
                           ${PROJECT_SOURCE_DIR}/src/probe)
target_link_libraries(test_secrets_collect PRIVATE gaudit_probe gaudit_config)
add_test(NAME secrets-collect COMMAND test_secrets_collect)

add_executable(test_sandbox test_sandbox.c)
target_compile_definitions(test_sandbox PRIVATE _GNU_SOURCE)
target_link_libraries(test_sandbox PRIVATE gaudit_sandbox)
add_test(NAME sandbox COMMAND test_sandbox)

add_executable(test_nft test_nft.c)
target_compile_definitions(test_nft PRIVATE _GNU_SOURCE)
target_link_libraries(test_nft PRIVATE gaudit_sandbox)
add_test(NAME nft COMMAND test_nft)

add_executable(test_lease test_lease.c)
target_link_libraries(test_lease PRIVATE gaudit_sandbox)
add_test(NAME lease COMMAND test_lease)

add_executable(test_private_files test_private_files.c)
target_include_directories(test_private_files PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/private-files/backend)
target_compile_definitions(test_private_files PRIVATE _GNU_SOURCE
  GAUDIT_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}/tmp")
target_link_libraries(test_private_files PRIVATE gaudit_backend)
add_test(NAME private-files COMMAND test_private_files)

add_executable(test_secret_scan test_secret_scan.c)
target_include_directories(test_secret_scan PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/private-files/backend)
target_compile_definitions(test_secret_scan PRIVATE _GNU_SOURCE
  GAUDIT_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}/tmp")
target_link_libraries(test_secret_scan PRIVATE gaudit_backend)
add_test(NAME secret-scan COMMAND test_secret_scan)

add_executable(test_listening test_listening.c)
target_include_directories(test_listening PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_compile_definitions(test_listening PRIVATE _GNU_SOURCE
  GAUDIT_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}/tmp")
target_link_libraries(test_listening PRIVATE gaudit_backend)
add_test(NAME listening COMMAND test_listening)

add_test(NAME icons COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/check-icons.sh ${PROJECT_SOURCE_DIR})

find_program(DESKTOP_FILE_VALIDATE desktop-file-validate)
if(DESKTOP_FILE_VALIDATE)
  add_test(NAME desktop-file
           COMMAND ${DESKTOP_FILE_VALIDATE} ${PROJECT_BINARY_DIR}/data/${GAUDIT_APP_ID}.desktop)
endif()

add_executable(test_capability test_capability.c)
target_link_libraries(test_capability PRIVATE gaudit_backend gaudit_config)
add_test(NAME capability COMMAND test_capability)

add_executable(test_integrity test_integrity.c)
target_compile_definitions(test_integrity PRIVATE _GNU_SOURCE)
target_link_libraries(test_integrity PRIVATE gaudit_sandbox)
add_test(NAME integrity COMMAND test_integrity)

# The rule engine, built against the test rules plus the plugins' real ones.
set(TEST_RULES ${CMAKE_CURRENT_BINARY_DIR}/rules)
foreach(rule loop alloc io eval bad)
  configure_file(data/rules/${rule}/report.scm ${TEST_RULES}/${rule}/report.scm COPYONLY)
endforeach()
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/private-files/rules/report.scm
               ${TEST_RULES}/core.private-files/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/updates/rules/report.scm
               ${TEST_RULES}/core.updates/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/shared-folder/rules/report.scm
               ${TEST_RULES}/core.shared-folder/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/remote-access/rules/report.scm
               ${TEST_RULES}/core.remote-access/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/cloud/rules/report.scm
               ${TEST_RULES}/core.cloud/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/firewall/rules/report.scm
               ${TEST_RULES}/core.firewall/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/flatpak/rules/report.scm
               ${TEST_RULES}/core.flatpak/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/snap/rules/report.scm
               ${TEST_RULES}/core.snap/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/appimage/rules/report.scm
               ${TEST_RULES}/core.appimage/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/file-sharing/rules/report.scm
               ${TEST_RULES}/core.file-sharing/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/antivirus/rules/report.scm
               ${TEST_RULES}/core.antivirus/report.scm COPYONLY)
configure_file(${PROJECT_SOURCE_DIR}/src/plugins/backup/rules/report.scm
               ${TEST_RULES}/core.backup/report.scm COPYONLY)
add_executable(test-engine ${PROJECT_SOURCE_DIR}/src/engine/main.c ${PROJECT_SOURCE_DIR}/src/engine/confine.c)
target_compile_definitions(test-engine PRIVATE _GNU_SOURCE ENGINE_RULES_DIR="${TEST_RULES}")
target_link_libraries(test-engine PRIVATE PkgConfig::GUILE gaudit_sandbox gaudit_config)
add_test(NAME engine COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/test_engine.sh
         $<TARGET_FILE:test-engine> ${CMAKE_CURRENT_SOURCE_DIR}/data/engine)

# The GUI's strict reading of a plugin's report (the view itself is not
# under test; its icon helper is stubbed).
pkg_check_modules(TEST_ADW REQUIRED IMPORTED_TARGET libadwaita-1)
add_executable(test_report test_report.c ${PROJECT_SOURCE_DIR}/src/gui/gaudit-report.c)
target_include_directories(test_report PRIVATE ${PROJECT_SOURCE_DIR}/src/gui)
target_link_libraries(test_report PRIVATE PkgConfig::TEST_ADW gaudit_backend gaudit_model gaudit_config)
add_test(NAME report COMMAND test_report ${CMAKE_CURRENT_SOURCE_DIR}/data/engine)

# Copies to external disks: parts hashed on the way, read back, Borg's warnings.
add_executable(test_disk_part test_disk_part.c ${PROJECT_SOURCE_DIR}/src/disks/part.c)
target_compile_definitions(test_disk_part PRIVATE _GNU_SOURCE)
target_include_directories(test_disk_part PRIVATE ${PROJECT_SOURCE_DIR}/src/disks)
target_link_libraries(test_disk_part PRIVATE PkgConfig::TEST_ADW)
add_test(NAME disk-part COMMAND test_disk_part)

# Which programs use a disk that could not be ejected.
add_executable(test_disk_holders test_disk_holders.c ${PROJECT_SOURCE_DIR}/src/disks/holders.c)
target_compile_definitions(test_disk_holders PRIVATE _GNU_SOURCE)
target_include_directories(test_disk_holders PRIVATE ${PROJECT_SOURCE_DIR}/src/disks)
target_link_libraries(test_disk_holders PRIVATE PkgConfig::TEST_ADW)
add_test(NAME disk-holders COMMAND test_disk_holders)

# The folders to search: what is taken, changed and removed.
add_executable(test_folders test_folders.c ${PROJECT_SOURCE_DIR}/src/gui/gaudit-task.c)
target_include_directories(test_folders PRIVATE ${PROJECT_SOURCE_DIR}/src/gui)
target_link_libraries(test_folders PRIVATE PkgConfig::TEST_ADW gaudit_backend gaudit_model gaudit_probe gaudit_config)
add_test(NAME folders COMMAND test_folders)

# The Private Files fixes, compiled in from the orchestrator's mode.
add_executable(test_fix test_fix.c ${PROJECT_SOURCE_DIR}/src/plugins/private-files/orchestrator/fix.c)
target_compile_definitions(test_fix PRIVATE _GNU_SOURCE)
target_include_directories(test_fix PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/private-files/orchestrator)
add_test(NAME fix COMMAND test_fix)

# Writing configuration as root: gAudit's own files only.
add_executable(test_conf_write test_conf_write.c ${PROJECT_SOURCE_DIR}/src/backend/debian/apt-conf.c)
target_compile_definitions(test_conf_write PRIVATE _GNU_SOURCE)
target_include_directories(test_conf_write PRIVATE ${PROJECT_SOURCE_DIR}/src/backend/debian
                           ${PROJECT_SOURCE_DIR}/src/backend/include)
target_link_libraries(test_conf_write PRIVATE gaudit_sandbox)
add_test(NAME conf-write COMMAND test_conf_write)

# The Updates collection: line format and facts from a made-up backend.
add_executable(test_updates test_updates.c ${PROJECT_SOURCE_DIR}/src/plugins/updates/orchestrator/updates.c
               ${PROJECT_SOURCE_DIR}/src/plugins/updates/common/vendor.c)
target_compile_definitions(test_updates PRIVATE _GNU_SOURCE)
target_include_directories(test_updates PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/updates/orchestrator
                                           ${PROJECT_SOURCE_DIR}/src/backend)
target_link_libraries(test_updates PRIVATE gaudit_probe)
add_test(NAME updates COMMAND test_updates)

# The apt operations: what a fix page shows is what the helper runs.
add_executable(test_apt_ops test_apt_ops.c)
target_compile_definitions(test_apt_ops PRIVATE _GNU_SOURCE
    SOURCES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data/apt-sources/upgraded/sources.list.d")
target_link_libraries(test_apt_ops PRIVATE gaudit_sandbox)
add_test(NAME apt-ops COMMAND test_apt_ops)

# Known vendor packages, the helper's side: the signed list, gpgv's status,
# the arguments, SHA-1, the shipped key, refusals before any signature.
add_executable(test_vendor test_vendor.c)
target_compile_definitions(test_vendor PRIVATE _GNU_SOURCE KEYS_DIR="${GAUDIT_BUILD_VENDOR_KEYS_DIR}"
    SIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/data/vendor/zoom-7.2.5.6661-gpgbuilder.asc")
target_link_libraries(test_vendor PRIVATE gaudit_sandbox)
add_dependencies(test_vendor vendor-keys)
add_test(NAME vendor COMMAND test_vendor)

# The GUI's environment: unwanted variables out, started again without them.
add_executable(test_environ test_environ.c ${PROJECT_SOURCE_DIR}/src/gui/gaudit-environ.c)
target_include_directories(test_environ PRIVATE ${PROJECT_SOURCE_DIR}/src/gui)
add_test(NAME environ COMMAND test_environ)

# A build that is not a developer build refuses to read or run anything from
# the build tree: configuring one with its install prefix inside the build
# tree must fail.
add_test(NAME release-paths
  COMMAND ${CMAKE_COMMAND} -S ${PROJECT_SOURCE_DIR} -B ${CMAKE_CURRENT_BINARY_DIR}/release-paths
          -DGAUDIT_DEVELOPER_BUILD=OFF
          -DCMAKE_INSTALL_PREFIX=${CMAKE_CURRENT_BINARY_DIR}/release-paths/inst)
set_tests_properties(release-paths PROPERTIES
  PASS_REGULAR_EXPRESSION "GAUDIT_HELPER_PATH")

# The orchestrator's filter: network sockets only when asked for.
add_executable(test_sandbox_net test_sandbox_net.c)
target_link_libraries(test_sandbox_net PRIVATE gaudit_sandbox)
add_test(NAME sandbox-net COMMAND test_sandbox_net)

# The signed manifest: signatures, format, time and version, files.
add_executable(test_manifest test_manifest.c)
target_link_libraries(test_manifest PRIVATE gaudit_sandbox)
add_test(NAME manifest COMMAND test_manifest)

# gAudit checking itself: the manifest's files, and the processes that ask.
add_executable(test_selfcheck test_selfcheck.c)
target_link_libraries(test_selfcheck PRIVATE gaudit_sandbox gaudit_probe)
add_test(NAME selfcheck COMMAND test_selfcheck)

# The names of the public share folder, generated from xdg-user-dirs' history.
add_executable(test_xdg_names test_xdg_names.c ${PROJECT_SOURCE_DIR}/src/backend/xdg-public-names.c)
target_include_directories(test_xdg_names PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
add_test(NAME xdg-names COMMAND test_xdg_names)

# The public share folder and the folders with a name it could have had.
add_executable(test_public_share test_public_share.c ${PROJECT_SOURCE_DIR}/src/backend/public-share.c ${PROJECT_SOURCE_DIR}/src/backend/listening.c
               ${PROJECT_SOURCE_DIR}/src/backend/xdg-public-names.c ${PROJECT_SOURCE_DIR}/src/backend/dconf-read.c)
target_include_directories(test_public_share PRIVATE ${PROJECT_SOURCE_DIR}/src/backend ${PROJECT_SOURCE_DIR}/src/backend/include ${PROJECT_SOURCE_DIR}/src/model/include)
target_compile_definitions(test_public_share PRIVATE
    DCONF_USER_1="${CMAKE_CURRENT_SOURCE_DIR}/data/dconf/user-1"
    DCONF_USER_2="${CMAKE_CURRENT_SOURCE_DIR}/data/dconf/user-2")
add_test(NAME public-share COMMAND test_public_share)

# dconf's database file, against one dconf itself compiled.
add_executable(test_dconf test_dconf.c)
target_include_directories(test_dconf PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_link_libraries(test_dconf PRIVATE gaudit_backend)
add_test(NAME dconf COMMAND test_dconf ${CMAKE_CURRENT_SOURCE_DIR}/data/dconf/user-1)

# The strict JSON reader (Pika Backup's files).
add_executable(test_json test_json.c)
target_include_directories(test_json PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_link_libraries(test_json PRIVATE gaudit_backend)
add_test(NAME json COMMAND test_json)

# Flatpak: what an app may reach, the lines, and the collection.
add_executable(test_flatpak_plugin test_flatpak_plugin.c
               ${PROJECT_SOURCE_DIR}/src/plugins/flatpak/orchestrator/flatpak-mode.c)
target_include_directories(test_flatpak_plugin PRIVATE
                           ${PROJECT_SOURCE_DIR}/src/plugins/flatpak/orchestrator
                           ${PROJECT_SOURCE_DIR}/src/plugins/flatpak/common ${PROJECT_SOURCE_DIR}/src/backend)
target_link_libraries(test_flatpak_plugin PRIVATE gaudit_probe gaudit_backend gaudit_config)
add_test(NAME flatpak-plugin COMMAND test_flatpak_plugin)

# Snap: the lines, the interface table, and the collection.
add_executable(test_snap_plugin test_snap_plugin.c
               ${PROJECT_SOURCE_DIR}/src/plugins/snap/orchestrator/snap-mode.c)
target_include_directories(test_snap_plugin PRIVATE
                           ${PROJECT_SOURCE_DIR}/src/plugins/snap/orchestrator
                           ${PROJECT_SOURCE_DIR}/src/plugins/snap/common ${PROJECT_SOURCE_DIR}/src/backend)
target_link_libraries(test_snap_plugin PRIVATE gaudit_probe gaudit_backend gaudit_config)
target_compile_definitions(test_snap_plugin PRIVATE _GNU_SOURCE)
add_test(NAME snap-plugin COMMAND test_snap_plugin)

# File Sharing: the settings readers, what is found on a tree, the lines.
add_executable(test_file_sharing test_file_sharing.c)
target_include_directories(test_file_sharing PRIVATE ${PROJECT_SOURCE_DIR}/src/backend
                           ${PROJECT_SOURCE_DIR}/src/plugins/file-sharing/common)
target_link_libraries(test_file_sharing PRIVATE gaudit_probe gaudit_backend gaudit_config)
add_test(NAME file-sharing COMMAND test_file_sharing)

# Antivirus: what is found on a tree, and the lines.
add_executable(test_antivirus test_antivirus.c)
target_include_directories(test_antivirus PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/antivirus/common)
target_link_libraries(test_antivirus PRIVATE gaudit_probe gaudit_backend gaudit_config)
add_test(NAME antivirus COMMAND test_antivirus)

# Backup: what Pika Backup and Deja Dup have set up, on a tree of its own.
add_executable(test_backup test_backup.c ${PROJECT_SOURCE_DIR}/src/plugins/backup/orchestrator/backup-mode.c)
target_include_directories(test_backup PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/backup/common
                           ${PROJECT_SOURCE_DIR}/src/plugins/backup/orchestrator ${PROJECT_SOURCE_DIR}/src/backend
                           ${PROJECT_SOURCE_DIR}/src/probe)
target_link_libraries(test_backup PRIVATE gaudit_probe gaudit_backend gaudit_config)
add_test(NAME backup COMMAND test_backup)

add_executable(test_extstore test_extstore.c)
target_include_directories(test_extstore PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/backup/common)
target_link_libraries(test_extstore PRIVATE gaudit_probe gaudit_backend gaudit_config)
add_test(NAME extstore COMMAND test_extstore)

add_executable(test_av_disks test_av_disks.c)
target_include_directories(test_av_disks PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/antivirus/common)
target_link_libraries(test_av_disks PRIVATE gaudit_probe gaudit_backend gaudit_config)
add_test(NAME av-disks COMMAND test_av_disks)

# The Vorta collector against a settings.db made in Vorta's shape.
pkg_check_modules(TEST_SQLITE IMPORTED_TARGET sqlite3)
if(TEST_SQLITE_FOUND AND TARGET gaudit-vorta-probe)
  add_executable(test_vorta test_vorta.c)
  target_include_directories(test_vorta PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/backup/common)
  target_link_libraries(test_vorta PRIVATE gaudit_probe gaudit_backend gaudit_config PkgConfig::TEST_SQLITE)
  add_test(NAME vorta COMMAND test_vorta $<TARGET_FILE:gaudit-vorta-probe>)
endif()

# Local or remote session, from logind's records on a tree of the test's own.
add_executable(test_local_session test_local_session.c ${PROJECT_SOURCE_DIR}/src/gui/gaudit-local-session.c)
target_include_directories(test_local_session PRIVATE ${PROJECT_SOURCE_DIR}/src/gui)
add_test(NAME local-session COMMAND test_local_session)

add_executable(test_admin_account test_admin_account.c ${PROJECT_SOURCE_DIR}/src/gui/gaudit-admin-account.c)
target_include_directories(test_admin_account PRIVATE ${PROJECT_SOURCE_DIR}/src/gui)
add_test(NAME admin-account COMMAND test_admin_account)

# Firewall: its line format, and its collection on a tree of the test's own.
add_executable(test_firewall test_firewall.c
               ${PROJECT_SOURCE_DIR}/src/plugins/firewall/orchestrator/firewall.c)
target_include_directories(test_firewall PRIVATE
                           ${PROJECT_SOURCE_DIR}/src/plugins/firewall/orchestrator
                           ${PROJECT_SOURCE_DIR}/src/plugins/firewall/common
                           ${PROJECT_SOURCE_DIR}/src/backend ${PROJECT_SOURCE_DIR}/src/probe)
target_link_libraries(test_firewall PRIVATE gaudit_probe gaudit_backend gaudit_config)
add_test(NAME firewall COMMAND test_firewall)

# Places: the fingerprint from a tree of the test's own, the list and the classification.
add_executable(test_place test_place.c)
target_include_directories(test_place PRIVATE
                           ${PROJECT_SOURCE_DIR}/src/plugins/firewall/common
                           ${PROJECT_SOURCE_DIR}/src/backend ${PROJECT_SOURCE_DIR}/src/probe)
target_link_libraries(test_place PRIVATE gaudit_probe gaudit_backend)
add_test(NAME place COMMAND test_place)

# gaudit-netguard: its decisions, the table's text, the physical interfaces.
add_executable(test_netguard test_netguard.c)
target_include_directories(test_netguard PRIVATE
                           ${PROJECT_SOURCE_DIR}/src/plugins/firewall/common
                           ${PROJECT_SOURCE_DIR}/src/backend ${PROJECT_SOURCE_DIR}/src/probe)
target_link_libraries(test_netguard PRIVATE gaudit_probe gaudit_backend)
add_test(NAME netguard COMMAND test_netguard)

# Places' companion: when it says something, and its user units in a home of
# the test's own.
add_executable(test_ng_notify test_ng_notify.c)
target_include_directories(test_ng_notify PRIVATE
                           ${PROJECT_SOURCE_DIR}/src/plugins/firewall/common
                           ${PROJECT_SOURCE_DIR}/src/backend ${PROJECT_SOURCE_DIR}/src/probe)
target_link_libraries(test_ng_notify PRIVATE gaudit_probe gaudit_backend)
add_test(NAME ng-notify COMMAND test_ng_notify)

# Shared Folder: its line format, and its collection on a home of the test's own.
add_executable(test_shared_folder test_shared_folder.c
               ${PROJECT_SOURCE_DIR}/src/plugins/shared-folder/orchestrator/shared.c
               ${PROJECT_SOURCE_DIR}/src/orchestrator/user-lock.c)
target_include_directories(test_shared_folder PRIVATE
                           ${PROJECT_SOURCE_DIR}/src/orchestrator
                           ${PROJECT_SOURCE_DIR}/src/plugins/shared-folder/orchestrator
                           ${PROJECT_SOURCE_DIR}/src/plugins/shared-folder/common
                           ${PROJECT_SOURCE_DIR}/src/backend ${PROJECT_SOURCE_DIR}/src/probe
                           ${PROJECT_SOURCE_DIR}/src/plugins/private-files/backend)
target_link_libraries(test_shared_folder PRIVATE gaudit_probe gaudit_backend)
add_test(NAME shared-folder COMMAND test_shared_folder)

# Remote Access: its line format, and its collection on a tree of the test's own.
add_executable(test_remote_access test_remote_access.c
               ${PROJECT_SOURCE_DIR}/src/plugins/remote-access/orchestrator/remote-mode.c
               ${PROJECT_SOURCE_DIR}/src/orchestrator/user-lock.c)
target_include_directories(test_remote_access PRIVATE
                           ${PROJECT_SOURCE_DIR}/src/orchestrator
                           ${PROJECT_SOURCE_DIR}/src/plugins/remote-access/orchestrator
                           ${PROJECT_SOURCE_DIR}/src/plugins/remote-access/common
                           ${PROJECT_SOURCE_DIR}/src/backend ${PROJECT_SOURCE_DIR}/src/probe)
target_compile_definitions(test_remote_access PRIVATE
    DCONF_USER_2="${CMAKE_CURRENT_SOURCE_DIR}/data/dconf/user-2")
target_link_libraries(test_remote_access PRIVATE gaudit_probe gaudit_backend)
add_test(NAME remote-access COMMAND test_remote_access)

# The SSH server's setup, units and authorized_keys, read on a tree of the test's own.
add_executable(test_ssh_config test_ssh_config.c)
target_include_directories(test_ssh_config PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_link_libraries(test_ssh_config PRIVATE gaudit_backend)
add_test(NAME ssh-config COMMAND test_ssh_config)

# Cloud folders: each client's files as documented, on a home of the test's own.
add_executable(test_cloud_folders test_cloud_folders.c ${PROJECT_SOURCE_DIR}/src/backend/cloud-folders.c)
target_include_directories(test_cloud_folders PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
add_test(NAME cloud-folders COMMAND test_cloud_folders)

# Cloud Services: its line format, and its collection on a home of the test's own.
add_executable(test_cloud test_cloud.c ${PROJECT_SOURCE_DIR}/src/plugins/cloud/orchestrator/cloud.c)
target_include_directories(test_cloud PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/cloud/orchestrator
                           ${PROJECT_SOURCE_DIR}/src/plugins/cloud/common
                           ${PROJECT_SOURCE_DIR}/src/backend ${PROJECT_SOURCE_DIR}/src/probe
                           ${PROJECT_SOURCE_DIR}/src/plugins/private-files/backend)
target_link_libraries(test_cloud PRIVATE gaudit_probe gaudit_backend)
target_compile_definitions(test_cloud PRIVATE
  CLOUD_RULE="${PROJECT_SOURCE_DIR}/src/plugins/cloud/rules/report.scm")
add_test(NAME cloud COMMAND test_cloud)

# The orchestrator passes every cloud command on to the plugin's mode.
add_test(NAME orchestrator-cloud
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/test_orchestrator_cloud.sh $<TARGET_FILE:gaudit-orchestrator>)

# gaudit-disks' scan notes renamed when a disk is mounted with a new name.
pkg_check_modules(DISKS_GLIB REQUIRED IMPORTED_TARGET glib-2.0)
add_executable(test_disks_notes test_disks_notes.c ${PROJECT_SOURCE_DIR}/src/disks/scan.c)
target_include_directories(test_disks_notes PRIVATE ${PROJECT_SOURCE_DIR}/src/disks
                                                    ${PROJECT_SOURCE_DIR}/src/plugins/backup/common
                                                    ${PROJECT_SOURCE_DIR}/src/plugins/antivirus/common)
target_link_libraries(test_disks_notes PRIVATE PkgConfig::DISKS_GLIB gaudit_probe gaudit_backend gaudit_config)
add_test(NAME disks-notes COMMAND test_disks_notes)

# The AppImage reader, on images made by the test itself.
if(TARGET gaudit_appimage_read)
  add_executable(test_appimage_read test_appimage_read.c)
  target_compile_definitions(test_appimage_read PRIVATE _GNU_SOURCE)
  target_include_directories(test_appimage_read PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(test_appimage_read PRIVATE gaudit_appimage_read)
  add_test(NAME appimage-read COMMAND test_appimage_read)

  add_executable(test_appimage_plugin test_appimage_plugin.c
                 ${PROJECT_SOURCE_DIR}/src/plugins/appimage/orchestrator/appimage-mode.c)
  target_compile_definitions(test_appimage_plugin PRIVATE _GNU_SOURCE)
  target_include_directories(test_appimage_plugin PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                             ${PROJECT_SOURCE_DIR}/src/plugins/appimage/orchestrator
                             ${PROJECT_SOURCE_DIR}/src/plugins/appimage/common
                             ${PROJECT_SOURCE_DIR}/src/backend)
  target_link_libraries(test_appimage_plugin PRIVATE gaudit_probe gaudit_backend gaudit_config gaudit_appimage_read)
  add_test(NAME appimage-plugin COMMAND test_appimage_plugin $<TARGET_FILE:gaudit-appimage-probe>)

  add_executable(test_appimage_verify test_appimage_verify.c)
  target_compile_definitions(test_appimage_verify PRIVATE _GNU_SOURCE)
  target_include_directories(test_appimage_verify PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(test_appimage_verify PRIVATE gaudit_appimage_read)
  add_test(NAME appimage-verify COMMAND test_appimage_verify)
endif()

# gaudit-xs-writer: the session with the user's side and the copies it keeps.
# The container for secondary copies kept by root: added at its end, dropped
# from its head, read back by tar itself.
add_executable(test_xs_box test_xs_box.c)
target_link_libraries(test_xs_box PRIVATE gaudit_xs_store)
add_test(NAME xs-box COMMAND test_xs_box)

add_executable(test_xs_writer test_xs_writer.c)
target_include_directories(test_xs_writer PRIVATE ${PROJECT_SOURCE_DIR}/src/helper)
target_link_libraries(test_xs_writer PRIVATE gaudit_xs_store)
add_test(NAME xs-writer COMMAND test_xs_writer $<TARGET_FILE:gaudit-xs-folder>)

# The help: the wiki's pages normalized, links checked (src/help).
if(TARGET gaudit-wiki-help)
  add_test(NAME wiki-help COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/test_wiki_help.sh $<TARGET_FILE:gaudit-wiki-help>)
endif()
