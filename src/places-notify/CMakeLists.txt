# SPDX-License-Identifier: GPL-3.0-only
# gaudit-places-notify: tells the user what Places decided for the network,
# and, when its notification is clicked, a small window to set the access
# for that network. A GApplication, started by a user path unit when
# gaudit-netguard writes its state file, and by GNOME over D-Bus when its
# notification is clicked (data/gaudit-places-notify.*).
pkg_check_modules(ADWAITA REQUIRED IMPORTED_TARGET gtk4 libadwaita-1>=1.5)
add_executable(gaudit-places-notify main.c ${PROJECT_SOURCE_DIR}/src/gui/gaudit-environ.c)
target_include_directories(gaudit-places-notify PRIVATE ${PROJECT_SOURCE_DIR}/src/gui)
target_link_libraries(gaudit-places-notify PRIVATE PkgConfig::ADWAITA gaudit_probe gaudit_config)
install(TARGETS gaudit-places-notify RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)
