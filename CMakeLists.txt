# SPDX-License-Identifier: GPL-3.0-only
cmake_minimum_required(VERSION 3.25)

# The version lives in VERSION, which commit-and-tag-version bumps on release.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" GAUDIT_VERSION LIMIT_COUNT 1)
project(gaudit VERSION ${GAUDIT_VERSION} LANGUAGES C CXX)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS VERSION)

include(GNUInstallDirs)
include(CheckPIESupported)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

check_pie_supported()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# --- Project settings -------------------------------------------------------

# Fixed project identity, deliberately not a cache variable (see AGENTS.md).
set(GAUDIT_APP_ID "io.github.jeblad.gaudit")
set(GAUDIT_APP_NAME "gAudit")
set(GAUDIT_DEVELOPER "John Erling Blad")
set(GAUDIT_WEBSITE "https://github.com/jeblad/gaudit")
# License: GPL-3.0-only
set(GETTEXT_PACKAGE ${PROJECT_NAME})

# Developer builds read runtime data (translations) from the build tree.
# Never enable this for packaging: there is deliberately no environment
# variable override for these paths in any build.
option(GAUDIT_DEVELOPER_BUILD "Use build-tree paths for runtime data" OFF)

set(GAUDIT_BUILD_LOCALEDIR ${PROJECT_BINARY_DIR}/locale)
if(GAUDIT_DEVELOPER_BUILD)
  set(GAUDIT_LOCALEDIR ${GAUDIT_BUILD_LOCALEDIR})
else()
  set(GAUDIT_LOCALEDIR ${CMAKE_INSTALL_FULL_LOCALEDIR})
endif()
set(GAUDIT_PKGLIBEXECDIR ${CMAKE_INSTALL_FULL_LIBEXECDIR}/gaudit)
# Plugins' rule files: <dir>/<plugin-id>/report.scm. Copied into the build
# tree for developer builds; root-owned under share/ when installed.
set(GAUDIT_BUILD_RULES_DIR ${PROJECT_BINARY_DIR}/plugins)
set(GAUDIT_INSTALL_RULES_DIR ${CMAKE_INSTALL_DATADIR}/gaudit/plugins)
# Vendors' signing keys (binary OpenPGP, made from the armored files at
# build time): in the build tree for developer builds, root-owned under
# share/ when installed.
set(GAUDIT_BUILD_VENDOR_KEYS_DIR ${PROJECT_BINARY_DIR}/keys/vendors)
# The help: the wiki's pages, normalized when building (src/help), each
# file's digest compiled into the GUI. In the build tree for developer
# builds, root-owned under share/ when installed.
set(GAUDIT_BUILD_HELP_DIR ${PROJECT_BINARY_DIR}/help)
set(GAUDIT_INSTALL_HELP_DIR ${CMAKE_INSTALL_DATADIR}/gaudit/help)
set(GAUDIT_INSTALL_VENDOR_KEYS_DIR ${CMAKE_INSTALL_DATADIR}/gaudit/keys/vendors)
# Collectors run from the build tree in developer builds. So does the
# helper: pkexec then asks for the password without the policy's message
# (the policy is not installed), and the binary it runs is writable by the
# developer. Never for packaging.
if(GAUDIT_DEVELOPER_BUILD)
  set(GAUDIT_HELPER_PATH ${PROJECT_BINARY_DIR}/src/helper/gaudit-helper)
  set(GAUDIT_ENGINE_PATH ${PROJECT_BINARY_DIR}/src/engine/gaudit-engine)
  set(GAUDIT_RULES_DIR ${GAUDIT_BUILD_RULES_DIR})
  set(GAUDIT_VENDOR_KEYS_DIR ${GAUDIT_BUILD_VENDOR_KEYS_DIR})
  set(GAUDIT_HELP_DIR ${GAUDIT_BUILD_HELP_DIR})
  set(GAUDIT_ORCHESTRATOR_PATH ${PROJECT_BINARY_DIR}/src/orchestrator/gaudit-orchestrator)
  set(GAUDIT_SCHEMA_DIR ${PROJECT_BINARY_DIR}/data/schemas)
  set(GAUDIT_FLATPAK_PROBE_PATH ${PROJECT_BINARY_DIR}/src/collectors/flatpak/gaudit-flatpak-probe)
  set(GAUDIT_SNAP_PROBE_PATH ${PROJECT_BINARY_DIR}/src/collectors/snap/gaudit-snap-probe)
  set(GAUDIT_DNF_PROBE_PATH ${PROJECT_BINARY_DIR}/src/collectors/dnf/gaudit-dnf-probe)
  set(GAUDIT_PACMAN_PROBE_PATH ${PROJECT_BINARY_DIR}/src/collectors/pacman/gaudit-pacman-probe)
  set(GAUDIT_VORTA_PROBE_PATH ${PROJECT_BINARY_DIR}/src/collectors/vorta/gaudit-vorta-probe)
  set(GAUDIT_APPIMAGE_PROBE_PATH ${PROJECT_BINARY_DIR}/src/collectors/appimage/gaudit-appimage-probe)
  set(GAUDIT_COPIES_PATH ${PROJECT_BINARY_DIR}/src/disks/gaudit-copies)
  set(GAUDIT_DISK_SCAN_PATH ${PROJECT_BINARY_DIR}/src/disks/gaudit-disk-scan)
  set(GAUDIT_XS_FOLDER_PATH ${PROJECT_BINARY_DIR}/src/xs-writer/gaudit-xs-folder)
  set(GAUDIT_PLACES_NOTIFY_PATH ${PROJECT_BINARY_DIR}/src/places-notify/gaudit-places-notify)
  set(GAUDIT_PF_SCHEDULE_PATH ${PROJECT_BINARY_DIR}/src/plugins/private-files/gaudit-pf-schedule)
  set(GAUDIT_GUI_RUN_PATH ${PROJECT_BINARY_DIR}/src/gui/gaudit)
else()
  set(GAUDIT_HELPER_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-helper)
  set(GAUDIT_ENGINE_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-engine)
  set(GAUDIT_RULES_DIR ${CMAKE_INSTALL_FULL_DATADIR}/gaudit/plugins)
  set(GAUDIT_VENDOR_KEYS_DIR ${CMAKE_INSTALL_FULL_DATADIR}/gaudit/keys/vendors)
  set(GAUDIT_HELP_DIR ${CMAKE_INSTALL_FULL_DATADIR}/gaudit/help)
  set(GAUDIT_ORCHESTRATOR_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-orchestrator)
  set(GAUDIT_SCHEMA_DIR "")  # the system schema directory
  set(GAUDIT_FLATPAK_PROBE_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-flatpak-probe)
  set(GAUDIT_SNAP_PROBE_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-snap-probe)
  set(GAUDIT_DNF_PROBE_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-dnf-probe)
  set(GAUDIT_PACMAN_PROBE_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-pacman-probe)
  set(GAUDIT_VORTA_PROBE_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-vorta-probe)
  set(GAUDIT_APPIMAGE_PROBE_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-appimage-probe)
  set(GAUDIT_COPIES_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-copies)
  set(GAUDIT_DISK_SCAN_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-disk-scan)
  set(GAUDIT_XS_FOLDER_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-xs-folder)
  set(GAUDIT_PLACES_NOTIFY_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-places-notify)
  set(GAUDIT_PF_SCHEDULE_PATH ${GAUDIT_PKGLIBEXECDIR}/gaudit-pf-schedule)
  set(GAUDIT_GUI_RUN_PATH ${CMAKE_INSTALL_FULL_BINDIR}/gaudit)
endif()
set(GAUDIT_GUI_PATH ${CMAKE_INSTALL_FULL_BINDIR}/gaudit)
# The signed manifest of gAudit's own files, and the lowest version the
# helper accepts (raise it with each release that must not be rolled back).
set(GAUDIT_MANIFEST_PATH ${CMAKE_INSTALL_FULL_DATADIR}/gaudit/manifest)
set(GAUDIT_MANIFEST_MIN_VERSION 1)
# What the helper expects the GUI to run as: the build tree's in developer
# builds, which also drop the check that code is root-owned.
if(GAUDIT_DEVELOPER_BUILD)
  set(GAUDIT_SELF_GUI_PATH ${PROJECT_BINARY_DIR}/src/gui/gaudit)
else()
  set(GAUDIT_SELF_GUI_PATH ${GAUDIT_GUI_PATH})
endif()

# --- Hardening and warnings -------------------------------------------------

add_compile_options(
  -Wall -Wextra -Wformat=2 -Werror=format-security -Wshadow
  -fstack-protector-strong -fstack-clash-protection
  "$<$<COMPILE_LANGUAGE:C>:-Wstrict-prototypes;-Wmissing-prototypes>"
  "$<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE;-D_FORTIFY_SOURCE=3>"
)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  add_compile_options(-fcf-protection)
endif()
add_link_options(
  LINKER:-z,relro LINKER:-z,now LINKER:-z,noexecstack LINKER:--as-needed
)

# --- Common -----------------------------------------------------------------

find_package(PkgConfig REQUIRED)

# Outside developer builds, nothing that runs or is read is ever taken from
# the build or the source tree: there the developer (or anything running as
# them) can change it, and the helper runs as root. A build that would is
# refused here, so it cannot be made by mistake.
if(NOT GAUDIT_DEVELOPER_BUILD)
  foreach(_path GAUDIT_HELPER_PATH GAUDIT_ORCHESTRATOR_PATH GAUDIT_ENGINE_PATH GAUDIT_RULES_DIR
                GAUDIT_MANIFEST_PATH GAUDIT_SELF_GUI_PATH
                GAUDIT_VENDOR_KEYS_DIR GAUDIT_HELP_DIR GAUDIT_LOCALEDIR GAUDIT_PKGLIBEXECDIR GAUDIT_SCHEMA_DIR
                GAUDIT_FLATPAK_PROBE_PATH GAUDIT_SNAP_PROBE_PATH GAUDIT_DNF_PROBE_PATH
                GAUDIT_PACMAN_PROBE_PATH GAUDIT_VORTA_PROBE_PATH GAUDIT_APPIMAGE_PROBE_PATH GAUDIT_COPIES_PATH GAUDIT_DISK_SCAN_PATH
                GAUDIT_PLACES_NOTIFY_PATH GAUDIT_XS_FOLDER_PATH GAUDIT_PF_SCHEDULE_PATH GAUDIT_GUI_RUN_PATH)
    foreach(_tree ${PROJECT_BINARY_DIR} ${PROJECT_SOURCE_DIR})
      string(FIND "${${_path}}" "${_tree}" _at)
      if(_at EQUAL 0)
        message(FATAL_ERROR "${_path} (${${_path}}) is inside ${_tree}: only developer builds "
                            "may read or run anything from the build or source tree.")
      endif()
    endforeach()
  endforeach()
endif()
configure_file(src/config.h.in ${PROJECT_BINARY_DIR}/config.h @ONLY)
add_library(gaudit_config INTERFACE)
target_include_directories(gaudit_config INTERFACE ${PROJECT_BINARY_DIR})

include(cmake/I18n.cmake)

add_subdirectory(src/model)
add_subdirectory(src/backend)
add_subdirectory(src/probe)
add_subdirectory(src/helper)
add_subdirectory(src/orchestrator)
add_subdirectory(src/engine)
add_subdirectory(src/collectors/flatpak)
add_subdirectory(src/collectors/snap)
add_subdirectory(src/collectors/dnf)
add_subdirectory(src/collectors/pacman)
add_subdirectory(src/collectors/vorta)
add_subdirectory(src/collectors/appimage)
add_subdirectory(src/gui)
add_subdirectory(src/disks)
add_subdirectory(src/places-notify)
add_subdirectory(src/netguard)
add_subdirectory(src/xs-writer)
add_subdirectory(src/plugins)
add_subdirectory(data)
if(GAUDIT_DEVELOPER_BUILD)
  add_subdirectory(tools)
endif()

enable_testing()
add_subdirectory(tests)
