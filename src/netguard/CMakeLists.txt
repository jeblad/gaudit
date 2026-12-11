# SPDX-License-Identifier: GPL-3.0-only
# gaudit-netguard: closes the local network to new connections unless the
# computer is at a place the user knows ("Places", AGENTS.md). Root, started
# only by the system (its units and NetworkManager's dispatcher), installed
# in libexec: /run is noexec on Ubuntu, so never under /run.
# The list is changed through the register, as the helper writes: conf-write.
add_executable(gaudit-netguard main.c ${PROJECT_SOURCE_DIR}/src/helper/conf-write.c
               ${PROJECT_SOURCE_DIR}/src/helper/sha256.c)
target_compile_definitions(gaudit-netguard PRIVATE _GNU_SOURCE)
target_include_directories(gaudit-netguard PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/firewall/common
                                                   ${PROJECT_SOURCE_DIR}/src/plugins/firewall/helper
                                                   ${PROJECT_SOURCE_DIR}/src/helper)
target_link_libraries(gaudit-netguard PRIVATE gaudit_probe gaudit_backend)
install(TARGETS gaudit-netguard RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)
