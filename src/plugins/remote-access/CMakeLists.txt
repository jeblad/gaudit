# SPDX-License-Identifier: GPL-3.0-only
# Remote Access (core.remote-access): what lets another computer see,
# control or log in to this one (John, 2026-12-01). Everything runs as the
# user; Remote Login is locked through the helper. What is found is in
# src/backend (public-share.c).
#   common/        the line format between orchestrator and GUI
#   orchestrator/  the "remote" mode
#   rules/         the report, in Guile (run by gaudit-engine)
target_sources(gaudit_probe PRIVATE common/ra-lines.c common/ssh-brake.c)
target_include_directories(gaudit_probe PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/common
                                        PRIVATE ${PROJECT_SOURCE_DIR}/src/probe)
target_sources(gaudit-orchestrator PRIVATE orchestrator/remote-mode.c)
target_include_directories(gaudit-orchestrator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/orchestrator
                                                   ${PROJECT_SOURCE_DIR}/src/backend)
target_sources(gaudit PRIVATE plugin.c gaudit-remote-access.c)
#   helper/        gAudit's own drop-in for the SSH server's brake, as root
target_sources(gaudit_sandbox PRIVATE helper/ssh-brake-set.c common/ssh-brake.c)
target_include_directories(gaudit_sandbox PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/helper
                                          ${CMAKE_CURRENT_SOURCE_DIR}/common)
target_include_directories(gaudit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

# Its own text domain: the report and the fix pages.
gaudit_plugin_domain(gaudit-remote-access ${CMAKE_CURRENT_SOURCE_DIR}/po)

set(GAUDIT_PLUGIN_ID core.remote-access)
configure_file(rules/report.scm ${GAUDIT_BUILD_RULES_DIR}/${GAUDIT_PLUGIN_ID}/report.scm COPYONLY)
install(FILES rules/report.scm DESTINATION ${GAUDIT_INSTALL_RULES_DIR}/${GAUDIT_PLUGIN_ID})
