# SPDX-License-Identifier: GPL-3.0-only
# The companions, two programs with a name each in GNOME, so their
# notifications are apart: gaudit-copies (Secondary Copies) offers a copy to
# a disk registered for them when it is plugged in, and writes the copies to
# a cloud folder; gaudit-disk-scan (Disk Scan) offers a scan of a disk
# plugged in that is not trusted now. GApplications, started by user units
# and by GNOME over D-Bus when a notification is clicked
# (data/gaudit-copies.*, data/gaudit-disk-scan.*).
pkg_check_modules(ADWAITA REQUIRED IMPORTED_TARGET gtk4 libadwaita-1>=1.5)
# gAudit's icons, compiled in as in the GUI (data/gaudit.gresource.xml).
find_program(GLIB_COMPILE_RESOURCES glib-compile-resources REQUIRED)
set(GAUDIT_RESOURCE_XML ${PROJECT_SOURCE_DIR}/data/gaudit.gresource.xml)
execute_process(COMMAND ${GLIB_COMPILE_RESOURCES} --generate-dependencies
                        --sourcedir ${PROJECT_SOURCE_DIR}/data ${GAUDIT_RESOURCE_XML}
                OUTPUT_VARIABLE GAUDIT_RESOURCE_DEPS OUTPUT_STRIP_TRAILING_WHITESPACE)
string(REPLACE "\n" ";" GAUDIT_RESOURCE_DEPS "${GAUDIT_RESOURCE_DEPS}")
add_custom_command(
  OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/gaudit-resources.c
  COMMAND ${GLIB_COMPILE_RESOURCES} --generate-source --sourcedir ${PROJECT_SOURCE_DIR}/data
          --target ${CMAKE_CURRENT_BINARY_DIR}/gaudit-resources.c ${GAUDIT_RESOURCE_XML}
  DEPENDS ${GAUDIT_RESOURCE_XML} ${GAUDIT_RESOURCE_DEPS}
  VERBATIM)

# What both share: the home folder, the setup, where a disk is mounted.
add_library(gaudit_companion STATIC companion.c ${PROJECT_SOURCE_DIR}/src/gui/gaudit-environ.c
                                    ${CMAKE_CURRENT_BINARY_DIR}/gaudit-resources.c)
target_include_directories(gaudit_companion PUBLIC ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/src/gui
                                                   ${PROJECT_SOURCE_DIR}/src/plugins/backup/common
                                                   ${PROJECT_SOURCE_DIR}/src/plugins/antivirus/common)
target_link_libraries(gaudit_companion PUBLIC PkgConfig::ADWAITA gaudit_probe gaudit_config)

# Secondary Copies: to external disks and to a cloud folder.
add_executable(gaudit-copies copies.c write.c part.c)
target_link_libraries(gaudit-copies PRIVATE gaudit_companion)
# Disk Scan: a disk plugged in, for Antivirus.
add_executable(gaudit-disk-scan disk-scan.c scan.c scan-run.c holders.c)
target_link_libraries(gaudit-disk-scan PRIVATE gaudit_companion)
install(TARGETS gaudit-copies gaudit-disk-scan RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)
