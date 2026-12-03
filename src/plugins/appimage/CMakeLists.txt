# SPDX-License-Identifier: GPL-3.0-only
# AppImages (core.appimage), after the Private Files pattern:
#   common/        the collection's lines, plain C (also built into the
#                  collector, src/collectors/appimage)
#   orchestrator/  the "appimage" mode: runs the collector, checks its lines
#   rules/         the report, in Guile (run by gaudit-engine)
target_sources(gaudit_probe PRIVATE common/appimage-lines.c)
target_include_directories(gaudit_probe PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/common
                                        PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_sources(gaudit-orchestrator PRIVATE orchestrator/appimage-mode.c)
target_include_directories(gaudit-orchestrator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/orchestrator
                                                   ${PROJECT_SOURCE_DIR}/src/backend)

target_sources(gaudit PRIVATE plugin.c gaudit-appimage.c)
target_include_directories(gaudit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

# Its own text domain: the report and the fix pages.
gaudit_plugin_domain(gaudit-appimage ${CMAKE_CURRENT_SOURCE_DIR}/po)

set(GAUDIT_PLUGIN_ID core.appimage)
configure_file(rules/report.scm ${GAUDIT_BUILD_RULES_DIR}/${GAUDIT_PLUGIN_ID}/report.scm COPYONLY)
install(FILES rules/report.scm DESTINATION ${GAUDIT_INSTALL_RULES_DIR}/${GAUDIT_PLUGIN_ID})
