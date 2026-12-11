# SPDX-License-Identifier: GPL-3.0-only
# Firewall (core.firewall), after the Private Files pattern:
#   common/        the collection's line format, parsed strictly
#   orchestrator/  the "firewall" mode: how the programs are set up, as the user
#   helper/        the nftables ruleset, as root with CAP_NET_ADMIN only
#   rules/         the report, in Guile (run by gaudit-engine)
target_sources(gaudit_probe PRIVATE common/firewall-io.c common/lan.c common/place.c common/netguard.c
                                   common/netguard-text.c common/ng-notify.c common/place-names.c)
target_include_directories(gaudit_probe PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/common
                                        PRIVATE ${PROJECT_SOURCE_DIR}/src/probe)
target_sources(gaudit-orchestrator PRIVATE orchestrator/firewall.c)
target_include_directories(gaudit-orchestrator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/orchestrator
                                                   ${PROJECT_SOURCE_DIR}/src/backend)
target_sources(gaudit PRIVATE plugin.c gaudit-firewall.c gaudit-places.c
               gaudit-places-edit.c gaudit-places-follow.c)
target_include_directories(gaudit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
# The local networks (common/lan.c) also in the helper, for the shared
# table of operations (Updates' common/apt-ops.h), which checks them.
target_sources(gaudit_sandbox PRIVATE helper/nft.c common/lan.c)
# Switching gaudit-netguard on and off: its texts only, not the place reader.
target_sources(gaudit_sandbox PRIVATE helper/netguard-set.c common/netguard-text.c)
target_include_directories(gaudit_sandbox PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/helper
                                          ${CMAKE_CURRENT_SOURCE_DIR}/common)

# Its own text domain: the report and the fix pages.
gaudit_plugin_domain(gaudit-firewall ${CMAKE_CURRENT_SOURCE_DIR}/po)

set(GAUDIT_PLUGIN_ID core.firewall)
configure_file(rules/report.scm ${GAUDIT_BUILD_RULES_DIR}/${GAUDIT_PLUGIN_ID}/report.scm COPYONLY)
install(FILES rules/report.scm DESTINATION ${GAUDIT_INSTALL_RULES_DIR}/${GAUDIT_PLUGIN_ID})
