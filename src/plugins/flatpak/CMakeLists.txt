# SPDX-License-Identifier: GPL-3.0-only
# Flatpak (core.flatpak), after the Private Files pattern:
#   common/        the collection's lines and the permission merge, plain C
#                  (also built into the collector, src/collectors/flatpak)
#   orchestrator/  the "flatpak" mode: runs the collector, checks its lines
#   rules/         the report, in Guile (run by gaudit-engine)
target_sources(gaudit_probe PRIVATE common/flatpak-lines.c common/flatpak-perms.c common/flatpak-auto.c)
target_include_directories(gaudit_probe PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/common
                                        PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_sources(gaudit-orchestrator PRIVATE orchestrator/flatpak-mode.c)
target_include_directories(gaudit-orchestrator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/orchestrator
                                                   ${PROJECT_SOURCE_DIR}/src/backend)
target_sources(gaudit PRIVATE plugin.c gaudit-flatpak.c)
#   helper/        gAudit's own timer for every account's apps, as root
target_sources(gaudit_sandbox PRIVATE helper/fp-auto-system.c common/flatpak-auto.c)
target_include_directories(gaudit_sandbox PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/helper
                                          ${CMAKE_CURRENT_SOURCE_DIR}/common)
target_include_directories(gaudit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

# Its own text domain: the report and the fix pages.
gaudit_plugin_domain(gaudit-flatpak ${CMAKE_CURRENT_SOURCE_DIR}/po)

set(GAUDIT_PLUGIN_ID core.flatpak)
configure_file(rules/report.scm ${GAUDIT_BUILD_RULES_DIR}/${GAUDIT_PLUGIN_ID}/report.scm COPYONLY)
install(FILES rules/report.scm DESTINATION ${GAUDIT_INSTALL_RULES_DIR}/${GAUDIT_PLUGIN_ID})
