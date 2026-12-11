# SPDX-License-Identifier: GPL-3.0-only
# Antivirus (core.antivirus), after the Firewall:
#   common/        what is found and the collection's lines, plain C
#   orchestrator/  the "antivirus" mode, as the user
#   rules/         the report, in Guile (run by gaudit-engine)
target_sources(gaudit_probe PRIVATE common/antivirus.c common/av-scan.c common/av-disks.c)
target_include_directories(gaudit_probe PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/common
                                        PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_sources(gaudit-orchestrator PRIVATE orchestrator/antivirus-mode.c)
target_include_directories(gaudit-orchestrator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/orchestrator)
target_sources(gaudit PRIVATE plugin.c gaudit-antivirus.c gaudit-av-disks.c gaudit-av-disks-page.c)
target_include_directories(gaudit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

# Its own text domain: the report and the fix pages.
gaudit_plugin_domain(gaudit-antivirus ${CMAKE_CURRENT_SOURCE_DIR}/po)

set(GAUDIT_PLUGIN_ID core.antivirus)
configure_file(rules/report.scm ${GAUDIT_BUILD_RULES_DIR}/${GAUDIT_PLUGIN_ID}/report.scm COPYONLY)
install(FILES rules/report.scm DESTINATION ${GAUDIT_INSTALL_RULES_DIR}/${GAUDIT_PLUGIN_ID})
