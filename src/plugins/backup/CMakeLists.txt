# SPDX-License-Identifier: GPL-3.0-only
# Backup (core.backup), after Antivirus:
#   common/        what is found and the collection's lines, plain C
#   orchestrator/  the "backup" mode, as the user
#   rules/         the report, in Guile (run by gaudit-engine)
target_sources(gaudit_probe PRIVATE common/backup.c common/bk-own.c common/vorta-lines.c common/extstore.c
                                    common/bk-choice.c ${PROJECT_SOURCE_DIR}/src/helper/sha256.c)
target_include_directories(gaudit_probe PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/common
                                        PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_sources(gaudit-orchestrator PRIVATE orchestrator/backup-mode.c orchestrator/extstore-mode.c)
target_include_directories(gaudit-orchestrator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/orchestrator)
target_sources(gaudit PRIVATE plugin.c gaudit-backup.c gaudit-extstore-page.c gaudit-setup-first.c gaudit-xs-disks.c
                              gaudit-xs-folders.c
                              gaudit-xs-cloud.c ${PROJECT_SOURCE_DIR}/src/xs-writer/upload-setup.c)
target_include_directories(gaudit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/src/xs-writer)

# Its own text domain: the report and the fix pages.
gaudit_plugin_domain(gaudit-backup ${CMAKE_CURRENT_SOURCE_DIR}/po)

set(GAUDIT_PLUGIN_ID core.backup)
configure_file(rules/report.scm ${GAUDIT_BUILD_RULES_DIR}/${GAUDIT_PLUGIN_ID}/report.scm COPYONLY)
install(FILES rules/report.scm DESTINATION ${GAUDIT_INSTALL_RULES_DIR}/${GAUDIT_PLUGIN_ID})

# In the helper: the disks for secondary copies kept from the account
# (helper/xs-set.c), with gaudit-xs-writer's list of them.
target_sources(gaudit_sandbox PRIVATE helper/xs-set.c)
# The writer's own: its list, the uploader's setup, and the container, which
# the helper changes at the user's word (the pool kept by root).
target_link_libraries(gaudit_sandbox PUBLIC gaudit_xs_store)
target_include_directories(gaudit_sandbox PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/helper ${PROJECT_SOURCE_DIR}/src/xs-writer)
