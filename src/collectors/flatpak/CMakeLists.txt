# SPDX-License-Identifier: GPL-3.0-only
# Flatpak collector: the only part of gAudit linked against libflatpak.
# Optional at build time; without it the Flatpak row is simply not shown.
pkg_check_modules(FLATPAK IMPORTED_TARGET flatpak)
if(FLATPAK_FOUND)
  # The plugin's line format and permission merge (src/plugins/flatpak/common).
  add_executable(gaudit-flatpak-probe gaudit-flatpak-probe.c
                 ${PROJECT_SOURCE_DIR}/src/plugins/flatpak/common/flatpak-lines.c
                 ${PROJECT_SOURCE_DIR}/src/plugins/flatpak/common/flatpak-perms.c
                 ${PROJECT_SOURCE_DIR}/src/plugins/flatpak/common/flatpak-auto.c
                 ${PROJECT_SOURCE_DIR}/src/backend/collector.c)
  target_compile_definitions(gaudit-flatpak-probe PRIVATE _GNU_SOURCE)
  target_include_directories(gaudit-flatpak-probe PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/flatpak/common
                             ${PROJECT_SOURCE_DIR}/src/backend ${PROJECT_SOURCE_DIR}/src/backend/include
                             ${PROJECT_SOURCE_DIR}/src/model/include)
  target_link_libraries(gaudit-flatpak-probe PRIVATE PkgConfig::FLATPAK)
  install(TARGETS gaudit-flatpak-probe RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)
  message(STATUS "Flatpak collector: enabled")
else()
  message(STATUS "Flatpak collector: disabled (libflatpak-dev not found)")
endif()
