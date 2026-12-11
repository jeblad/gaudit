# SPDX-License-Identifier: GPL-3.0-only
# gaudit-disks: when a disk is put in, offers a copy to it (a disk
# registered for secondary copies) or a scan of it (one not trusted now). A GApplication, started by a user unit bound
# to the disk's device unit, and by GNOME over D-Bus when its notification
# is clicked (data/gaudit-disks.*).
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

add_executable(gaudit-disks main.c write.c part.c scan.c scan-run.c holders.c ${PROJECT_SOURCE_DIR}/src/gui/gaudit-environ.c
               ${CMAKE_CURRENT_BINARY_DIR}/gaudit-resources.c)
target_include_directories(gaudit-disks PRIVATE ${PROJECT_SOURCE_DIR}/src/gui
                                                   ${PROJECT_SOURCE_DIR}/src/plugins/backup/common
                                                   ${PROJECT_SOURCE_DIR}/src/plugins/antivirus/common)
target_link_libraries(gaudit-disks PRIVATE PkgConfig::ADWAITA gaudit_probe gaudit_config)
install(TARGETS gaudit-disks RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)
