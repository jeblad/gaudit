# SPDX-License-Identifier: GPL-3.0-only
# GUI: controller and view in C (GTK4 + libadwaita).
# libadwaita 1.5 for AdwDialog; the shortcuts dialog uses 1.8 when available.
pkg_check_modules(ADWAITA REQUIRED IMPORTED_TARGET gtk4 libadwaita-1>=1.5)

# Icons used inside the app, compiled in (data/gaudit.gresource.xml).
find_program(GLIB_COMPILE_RESOURCES glib-compile-resources REQUIRED)
set(GAUDIT_RESOURCE_XML ${PROJECT_SOURCE_DIR}/data/gaudit.gresource.xml)
execute_process(COMMAND ${GLIB_COMPILE_RESOURCES} --generate-dependencies
                        --sourcedir ${PROJECT_SOURCE_DIR}/data ${GAUDIT_RESOURCE_XML}
                OUTPUT_VARIABLE GAUDIT_RESOURCE_DEPS OUTPUT_STRIP_TRAILING_WHITESPACE)
string(REPLACE "\n" ";" GAUDIT_RESOURCE_DEPS "${GAUDIT_RESOURCE_DEPS}")
# The list is read when configuring: a changed resource file configures again.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${GAUDIT_RESOURCE_XML})
add_custom_command(
  OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/gaudit-resources.c
  COMMAND ${GLIB_COMPILE_RESOURCES} --generate-source --sourcedir ${PROJECT_SOURCE_DIR}/data
          --target ${CMAKE_CURRENT_BINARY_DIR}/gaudit-resources.c ${GAUDIT_RESOURCE_XML}
  DEPENDS ${GAUDIT_RESOURCE_XML} ${GAUDIT_RESOURCE_DEPS}
  VERBATIM)

# The help: the wiki's pages (the submodule wiki/, at the version it is
# checked out at), normalized by gaudit-wiki-help into GAUDIT_BUILD_HELP_DIR
# and installed as files; only each file's SHA-256 is compiled in, so the
# GUI reads a page only while it is as built. The tool also stops the build
# on a link to a page that is not there, or a plugin's page not reached
# from the plugin's own.
set(GAUDIT_HELP_DIGESTS ${CMAKE_CURRENT_BINARY_DIR}/gaudit-help-digests.c)
set(GAUDIT_WIKI_DIR ${PROJECT_SOURCE_DIR}/wiki)
if(EXISTS ${GAUDIT_WIKI_DIR}/Home.md)
  pkg_check_modules(HELP_GLIB REQUIRED IMPORTED_TARGET glib-2.0)
  add_executable(gaudit-wiki-help ${PROJECT_SOURCE_DIR}/src/help/wiki-help.c)
  target_link_libraries(gaudit-wiki-help PRIVATE PkgConfig::HELP_GLIB)
  file(GLOB GAUDIT_WIKI_PAGES CONFIGURE_DEPENDS ${GAUDIT_WIKI_DIR}/*.md ${GAUDIT_WIKI_DIR}/images/*)
  # Which version of the wiki: read when configuring, and configured again
  # when the submodule moves to another commit.
  set(GAUDIT_WIKI_COMMIT "")
  set(GAUDIT_WIKI_DATE "")
  find_package(Git QUIET)
  if(GIT_FOUND)
    execute_process(COMMAND ${GIT_EXECUTABLE} -C ${GAUDIT_WIKI_DIR} log -1 "--format=%h %cs"
                    OUTPUT_VARIABLE _wiki_log OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET
                    RESULT_VARIABLE _wiki_rc)
    if(_wiki_rc EQUAL 0 AND _wiki_log MATCHES "^[0-9a-f]+ [0-9-]+$")
      string(REPLACE " " ";" _wiki_log "${_wiki_log}")
      list(GET _wiki_log 0 GAUDIT_WIKI_COMMIT)
      list(GET _wiki_log 1 GAUDIT_WIKI_DATE)
      execute_process(COMMAND ${GIT_EXECUTABLE} -C ${GAUDIT_WIKI_DIR} status --porcelain
                      OUTPUT_VARIABLE _wiki_changed OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
      if(NOT _wiki_changed STREQUAL "")
        string(APPEND GAUDIT_WIKI_COMMIT "+")  # pages changed since that commit
      endif()
      execute_process(COMMAND ${GIT_EXECUTABLE} -C ${GAUDIT_WIKI_DIR} rev-parse --absolute-git-dir
                      OUTPUT_VARIABLE _wiki_git OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
      execute_process(COMMAND ${GIT_EXECUTABLE} -C ${GAUDIT_WIKI_DIR} symbolic-ref -q HEAD
                      OUTPUT_VARIABLE _wiki_ref OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
      foreach(_f ${_wiki_git}/HEAD ${_wiki_git}/${_wiki_ref})
        if(EXISTS ${_f} AND NOT IS_DIRECTORY ${_f})
          set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${_f})
        endif()
      endforeach()
    endif()
  endif()
  # The plugins' own pages, from their descriptions (.wiki = "...").
  file(GLOB _plugin_files ${PROJECT_SOURCE_DIR}/src/plugins/*/plugin.c)
  set(_plugin_pages "")
  foreach(_pf ${_plugin_files})
    file(STRINGS ${_pf} _wiki_lines REGEX "\\.wiki = \"[A-Za-z0-9-]+\"")
    foreach(_l ${_wiki_lines})
      string(REGEX REPLACE ".*\\.wiki = \"([A-Za-z0-9-]+)\".*" "\\1" _page "${_l}")
      list(APPEND _plugin_pages --plugin ${_page})
    endforeach()
  endforeach()
  add_custom_command(
    OUTPUT ${GAUDIT_HELP_DIGESTS}
    COMMAND gaudit-wiki-help ${GAUDIT_WIKI_DIR} ${GAUDIT_BUILD_HELP_DIR} en "${GAUDIT_WIKI_COMMIT}"
            "${GAUDIT_WIKI_DATE}" ${GAUDIT_HELP_DIGESTS} ${_plugin_pages}
    DEPENDS gaudit-wiki-help ${GAUDIT_WIKI_PAGES} ${_plugin_files}
    COMMENT "Normalizing the wiki's pages for the help"
    VERBATIM)
  install(DIRECTORY ${GAUDIT_BUILD_HELP_DIR}/ DESTINATION ${GAUDIT_INSTALL_HELP_DIR})
else()
  # No wiki checked out (a source archive without the submodule): no help,
  # and Information and Read more go to the wiki in the browser.
  message(WARNING "wiki/ is not checked out: the program is built without its help")
  file(WRITE ${GAUDIT_HELP_DIGESTS}
       "/* SPDX-License-Identifier: GPL-3.0-only */\n#include \"gaudit-help.h\"\n"
       "const GauditHelpDigest gaudit_help_digests[] = { { NULL, NULL } };\n"
       "const char gaudit_help_lang[] = \"en\";\n")
endif()

add_executable(gaudit
  ${CMAKE_CURRENT_BINARY_DIR}/gaudit-resources.c
  ${GAUDIT_HELP_DIGESTS}
  gaudit-help.c
  main.c
  gaudit-environ.c
  gaudit-local-session.c
  gaudit-admin-account.c
  gaudit-environ-page.c
  gaudit-app.c
  gaudit-orchestrator.c
  gaudit-run-page.c
  gaudit-report.c
  gaudit-report-run.c
  gaudit-crossfade.c
  gaudit-shield-color.c
  gaudit-self.c
  gaudit-sourceless-page.c
  gaudit-session.c
  gaudit-window.c
  gaudit-task.c
  gaudit-task-page.c
  gaudit-folders.c gaudit-look-for.c
  gaudit-lock-page.c
)
target_include_directories(gaudit PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/src/backend)
target_link_libraries(gaudit PRIVATE PkgConfig::ADWAITA gaudit_model gaudit_backend gaudit_probe gaudit_config)
install(TARGETS gaudit RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
