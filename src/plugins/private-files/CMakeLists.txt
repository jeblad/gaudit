# SPDX-License-Identifier: GPL-3.0-only
# Private Files (core.private-files): the known locations for Home, and the
# deep scan of the home directory. Everything runs as the user.
#   backend/       the scans themselves
#   common/        the line format between orchestrator and GUI
#   orchestrator/  the "secrets" mode
#   rules/         the report, in Guile (run by gaudit-engine)
target_sources(gaudit_backend PRIVATE backend/private-files.c backend/secret-scan.c common/look-for.c common/pf-schedule.c)
target_include_directories(gaudit_backend PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/backend
                                                 ${CMAKE_CURRENT_SOURCE_DIR}/common)
target_sources(gaudit_probe PRIVATE common/secrets-io.c)
target_include_directories(gaudit_probe PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/common
                                        PRIVATE ${PROJECT_SOURCE_DIR}/src/probe)
target_sources(gaudit-orchestrator PRIVATE orchestrator/secrets.c orchestrator/fix.c)
target_include_directories(gaudit-orchestrator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/orchestrator
                                                   ${PROJECT_SOURCE_DIR}/src/probe)
target_sources(gaudit PRIVATE plugin.c gaudit-private-files.c gaudit-pf-schedule-section.c)
target_include_directories(gaudit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

# Its own text domain: the report and the fix pages.
gaudit_plugin_domain(gaudit-private-files ${CMAKE_CURRENT_SOURCE_DIR}/po)

set(GAUDIT_PLUGIN_ID core.private-files)
configure_file(rules/report.scm ${GAUDIT_BUILD_RULES_DIR}/${GAUDIT_PLUGIN_ID}/report.scm COPYONLY)
install(FILES rules/report.scm DESTINATION ${GAUDIT_INSTALL_RULES_DIR}/${GAUDIT_PLUGIN_ID})

# The search on a schedule (schedule/): gaudit-pf-schedule, a background
# program with no window, started only by the user's timer. The
# fingerprints are a library of their own, for it and its tests.
pkg_check_modules(PF_GIO REQUIRED IMPORTED_TARGET gio-2.0)
add_library(gaudit_pf_prints STATIC schedule/prints.c)
target_include_directories(gaudit_pf_prints PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/schedule
                                                   ${CMAKE_CURRENT_SOURCE_DIR}/common)
target_link_libraries(gaudit_pf_prints PUBLIC PkgConfig::PF_GIO gaudit_probe)
pkg_check_modules(PF_SECRET REQUIRED IMPORTED_TARGET libsecret-1)
add_executable(gaudit-pf-schedule schedule/main.c ${PROJECT_SOURCE_DIR}/src/gui/gaudit-environ.c)
target_include_directories(gaudit-pf-schedule PRIVATE ${PROJECT_SOURCE_DIR}/src/gui)
target_link_libraries(gaudit-pf-schedule PRIVATE gaudit_pf_prints gaudit_backend PkgConfig::PF_SECRET gaudit_config)
install(TARGETS gaudit-pf-schedule RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)
