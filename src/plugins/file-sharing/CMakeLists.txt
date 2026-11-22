# SPDX-License-Identifier: GPL-3.0-only
# File Sharing (core.file-sharing), after the Private Files pattern:
#   common/        the collection's lines, plain C (what is found is in
#                  src/backend/file-sharing.c)
#   orchestrator/  the "p2p" mode, as the user
#   rules/         the report, in Guile (run by gaudit-engine)
target_sources(gaudit_probe PRIVATE common/fs-lines.c)
target_include_directories(gaudit_probe PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/common
                                        PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_sources(gaudit-orchestrator PRIVATE orchestrator/p2p-mode.c)
target_include_directories(gaudit-orchestrator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/orchestrator
                                                   ${PROJECT_SOURCE_DIR}/src/backend
                                                   ${PROJECT_SOURCE_DIR}/src/plugins/private-files/backend)
target_sources(gaudit PRIVATE plugin.c gaudit-file-sharing.c)
target_include_directories(gaudit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

# Its own text domain: the report and the fix pages.
gaudit_plugin_domain(gaudit-file-sharing ${CMAKE_CURRENT_SOURCE_DIR}/po)

set(GAUDIT_PLUGIN_ID core.file-sharing)
configure_file(rules/report.scm ${GAUDIT_BUILD_RULES_DIR}/${GAUDIT_PLUGIN_ID}/report.scm COPYONLY)
install(FILES rules/report.scm DESTINATION ${GAUDIT_INSTALL_RULES_DIR}/${GAUDIT_PLUGIN_ID})
