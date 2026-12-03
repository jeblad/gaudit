# SPDX-License-Identifier: GPL-3.0-only
# AppImage collector: reads the AppImages in known places without running
# them. The only part of gAudit linked against libzstd and zlib (the squashfs
# inside an AppImage is compressed with one of them). Optional at build time.
pkg_check_modules(APPIMAGE_DEPS IMPORTED_TARGET libzstd zlib)
if(APPIMAGE_DEPS_FOUND)
  add_library(gaudit_appimage_read STATIC appimage-read.c appimage-verify.c)
  target_compile_definitions(gaudit_appimage_read PRIVATE _GNU_SOURCE)
  target_include_directories(gaudit_appimage_read PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(gaudit_appimage_read PUBLIC PkgConfig::APPIMAGE_DEPS)

  add_executable(gaudit-appimage-probe gaudit-appimage-probe.c
                 ${PROJECT_SOURCE_DIR}/src/plugins/appimage/common/appimage-lines.c
                 ${PROJECT_SOURCE_DIR}/src/backend/collector.c)
  target_compile_definitions(gaudit-appimage-probe PRIVATE _GNU_SOURCE)
  target_include_directories(gaudit-appimage-probe PRIVATE ${PROJECT_SOURCE_DIR}/src/plugins/appimage/common
                             ${PROJECT_SOURCE_DIR}/src/backend ${PROJECT_SOURCE_DIR}/src/backend/include
                             ${PROJECT_SOURCE_DIR}/src/model/include)
  target_link_libraries(gaudit-appimage-probe PRIVATE gaudit_appimage_read)
  install(TARGETS gaudit-appimage-probe RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)
  message(STATUS "AppImage collector: enabled")
else()
  message(STATUS "AppImage collector: disabled (libzstd or zlib not found)")
endif()
