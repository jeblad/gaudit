# SPDX-License-Identifier: GPL-3.0-only
# gaudit-xs-writer: writes the secondary copies to their disks as root, so
# nothing on the user's account can change the copies already there
# (AGENTS.md, "A secondary copy on external disks"). The user's side reads
# the backup and encrypts it; this only keeps what is on the disk. Plain C,
# no GLib: it runs as root on what the user's side sends. Started only by
# systemd, one for each connection to its socket; installed in libexec.
add_library(gaudit_xs_store STATIC store.c session.c mount.c disks.c record.c box.c upload-plan.c upload-setup.c ${PROJECT_SOURCE_DIR}/src/helper/sha256.c)
target_compile_definitions(gaudit_xs_store PRIVATE _GNU_SOURCE)
target_include_directories(gaudit_xs_store PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
                                           PRIVATE ${PROJECT_SOURCE_DIR}/src/helper)

add_executable(gaudit-xs-writer main.c)
target_link_libraries(gaudit-xs-writer PRIVATE gaudit_xs_store)
install(TARGETS gaudit-xs-writer RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)

# gaudit-xs-folder: the same session as the user, with a folder of the
# user's own as its disk (a cloud folder), started by gaudit-copies.
add_executable(gaudit-xs-folder folder.c)
target_link_libraries(gaudit-xs-folder PRIVATE gaudit_xs_store)
install(TARGETS gaudit-xs-folder RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)

# gaudit-xs-upload: the copies kept by root, uploaded by root with rclone,
# the only part of the secondary copies with the network. Started by its
# path unit when the writer has changed the container.
add_executable(gaudit-xs-upload upload.c)
target_link_libraries(gaudit-xs-upload PRIVATE gaudit_xs_store)
install(TARGETS gaudit-xs-upload RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/gaudit)
