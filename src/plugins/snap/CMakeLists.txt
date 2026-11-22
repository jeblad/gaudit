# SPDX-License-Identifier: GPL-3.0-only
# Snap (core.snap), after the Private Files pattern:
#   common/        the collection's lines and the interface table, plain C
#                  (also built into the collector, src/collectors/snap)
#   orchestrator/  the "snap" mode: runs the collector, checks its lines
#   rules/         the report, in Guile (run by gaudit-engine)
target_sources(gaudit_probe PRIVATE common/snap-lines.c common/snap-ifaces.c)
target_include_directories(gaudit_probe PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/common
                                        PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_sources(gaudit-orchestrator PRIVATE orchestrator/snap-mode.c)
target_include_directories(gaudit-orchestrator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/orchestrator
                                                   ${PROJECT_SOURCE_DIR}/src/backend)
target_sources(gaudit PRIVATE plugin.c gaudit-snap.c)
target_include_directories(gaudit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

# Its own text domain: the report and the fix pages.
gaudit_plugin_domain(gaudit-snap ${CMAKE_CURRENT_SOURCE_DIR}/po)

set(GAUDIT_PLUGIN_ID core.snap)
configure_file(rules/report.scm ${GAUDIT_BUILD_RULES_DIR}/${GAUDIT_PLUGIN_ID}/report.scm COPYONLY)
install(FILES rules/report.scm DESTINATION ${GAUDIT_INSTALL_RULES_DIR}/${GAUDIT_PLUGIN_ID})
