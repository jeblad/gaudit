# SPDX-License-Identifier: GPL-3.0-only
# Vorta collector: reads Vorta's own SQLite database. The only part of
# gAudit linked against libsqlite3. Optional at build time.
pkg_check_modules(VORTA_DEPS IMPORTED_TARGET sqlite3)
if(VORTA_DEPS_FOUND)
  add_executable(gaudit-vorta-probe gaudit-vorta-probe.c
                 ${PROJECT_SOURCE_DIR}/src/plugins/backup/common/vorta-lines.c
                 ${PROJECT_SOURCE_DIR}/src/probe/probe-quote.c
                 ${PROJECT_SOURCE_DIR}/src/backend/collector.c)
  target_compile_definitions(gaudit-vorta-probe PRIVATE _GNU_SOURCE)
  target_include_directories(gaudit-vorta-probe PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/backup/common
                             ${PROJECT_SOURCE_DIR}/src/probe ${PROJECT_SOURCE_DIR}/src/backend
                             ${PROJECT_SOURCE_DIR}/src/backend/include ${PROJECT_SOURCE_DIR}/src/model/include)
  target_link_libraries(gaudit-vorta-probe PRIVATE PkgConfig::VORTA_DEPS)
  install(TARGETS gaudit-vorta-probe RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)
  message(STATUS "Vorta collector: enabled")
else()
  message(STATUS "Vorta collector: disabled (sqlite3 not found)")
endif()
