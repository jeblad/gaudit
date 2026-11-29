# SPDX-License-Identifier: GPL-3.0-only
# What crosses the pipes between the orchestrator, the helper and the GUI
# (runs on request, packages without a source), plain C without GTK. Home's
# own status probes are gone (2026-11-29): its rows come from the plugins.
add_library(gaudit_probe STATIC probe-quote.c run-io.c sourceless-io.c)
target_include_directories(gaudit_probe PUBLIC include PRIVATE ${PROJECT_SOURCE_DIR}/src/backend)
target_link_libraries(gaudit_probe PUBLIC gaudit_backend gaudit_model)
