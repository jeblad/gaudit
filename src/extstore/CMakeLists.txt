# SPDX-License-Identifier: GPL-3.0-only
# gaudit-extstore: offers a copy to an external disk when one of the user's
# registered disks is put in. A GApplication, started by a user unit bound
# to the disk's device unit, and by GNOME over D-Bus when its notification
# is clicked (data/gaudit-extstore.*).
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

add_executable(gaudit-extstore main.c write.c ${PROJECT_SOURCE_DIR}/src/gui/gaudit-environ.c
               ${CMAKE_CURRENT_BINARY_DIR}/gaudit-resources.c)
target_include_directories(gaudit-extstore PRIVATE ${PROJECT_SOURCE_DIR}/src/gui
                                                   ${PROJECT_SOURCE_DIR}/src/plugins/backup/common)
target_link_libraries(gaudit-extstore PRIVATE PkgConfig::ADWAITA gaudit_probe gaudit_config)
install(TARGETS gaudit-extstore RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)
