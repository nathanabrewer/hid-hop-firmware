# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20)

# Board can be set via -b flag or defaults to DK
if(NOT DEFINED BOARD)
    set(BOARD nrf52840dk_nrf52840)
endif()

# Base config + board-specific config if it exists
set(CONF_FILE "prj.conf")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/boards/${BOARD}.conf")
    set(CONF_FILE "${CONF_FILE};boards/${BOARD}.conf")
endif()

# Bluetooth mesh: BENCH BUILDS ONLY. Anyone who holds a mesh's network and
# application keys can join it from radio range and type on the computer of
# every unit in it, and the mesh code has no other protection. No image that
# leaves the bench may contain mesh; the default build has none.
option(HIDHOP_MESH_BENCH
    "BENCH ONLY: compile in Bluetooth mesh, with keys from -DHIDHOP_MESH_KEYS" OFF)
set(HIDHOP_MESH_KEYS "" CACHE FILEPATH
    "BENCH ONLY: this bench's mesh key file, kept outside the repository")
if(HIDHOP_MESH_BENCH)
    set(CONF_FILE "${CONF_FILE};profiles/mesh-bench.conf")

    # The keys come from a file each bench makes for itself and keeps out of
    # Git (profiles/mesh-bench-keys.example.txt), never from the source: keys
    # in a public repository would let anyone who reads it join the bench's
    # mesh. Keys that were once published in the source are refused, and so
    # is a key file inside the source tree or inside any other Git working
    # tree (another checkout of this repository, say), where it could be
    # committed. Messages never print a key.
    if(NOT HIDHOP_MESH_KEYS OR NOT EXISTS "${HIDHOP_MESH_KEYS}"
       OR IS_DIRECTORY "${HIDHOP_MESH_KEYS}")
        message(FATAL_ERROR
            "A mesh bench build needs -DHIDHOP_MESH_KEYS=<file>: this bench's own "
            "keys, in a file outside the repository (see "
            "profiles/mesh-bench-keys.example.txt).")
    endif()
    file(REAL_PATH "${HIDHOP_MESH_KEYS}" _mesh_keys_file)
    file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}" _mesh_source_dir)
    # Compared without regard to case: the path may be typed with other
    # capitals on a case-insensitive file system, and REAL_PATH need not
    # restore them.
    string(TOLOWER "${_mesh_keys_file}/" _mesh_keys_lower)
    string(TOLOWER "${_mesh_source_dir}/" _mesh_source_lower)
    string(FIND "${_mesh_keys_lower}" "${_mesh_source_lower}" _mesh_in_tree)
    if(_mesh_in_tree EQUAL 0)
        message(FATAL_ERROR
            "The mesh key file is inside the source tree; keep it outside the "
            "repository so it can never be committed.")
    endif()
    # Any Git working tree, not only this one. Without Git the build cannot
    # tell, so it stops rather than assume. GIT_DIR and GIT_WORK_TREE are
    # cleared so the question is asked of the key file's own folder.
    find_program(_mesh_git git)
    if(NOT _mesh_git)
        message(FATAL_ERROR
            "A mesh bench build needs git to check that the mesh key file is "
            "outside every Git working tree.")
    endif()
    get_filename_component(_mesh_keys_dir "${_mesh_keys_file}" DIRECTORY)
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E env --unset=GIT_DIR --unset=GIT_WORK_TREE
                "${_mesh_git}" -C "${_mesh_keys_dir}" rev-parse --is-inside-work-tree
        RESULT_VARIABLE _mesh_git_rc
        OUTPUT_VARIABLE _mesh_git_out
        ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(_mesh_git_rc EQUAL 0 AND _mesh_git_out STREQUAL "true")
        message(FATAL_ERROR
            "The mesh key file is inside a Git working tree (${_mesh_keys_dir}); "
            "keep it outside every repository so it can never be committed there.")
    endif()
    set(_mesh_published
        "4849442d484f502d4e45544b45593031"   # "HID-HOP-NETKEY01"
        "4849442d484f502d4150504b45593031")  # "HID-HOP-APPKEY01"
    file(STRINGS "${_mesh_keys_file}" _mesh_lines)
    set(_mesh_net_key "")
    set(_mesh_app_key "")
    foreach(_line IN LISTS _mesh_lines)
        if(_line MATCHES "^[ \t]*(net_key|app_key)[ \t]+([0-9A-Fa-f]+)[ \t]*$")
            string(TOLOWER "${CMAKE_MATCH_2}" _value)
            set(_mesh_${CMAKE_MATCH_1} "${_value}")
        endif()
    endforeach()
    foreach(_name net_key app_key)
        set(_value "${_mesh_${_name}}")
        string(LENGTH "${_value}" _length)
        if(NOT _length EQUAL 32)
            message(FATAL_ERROR
                "The mesh key file needs a ${_name} line of 32 hex digits (16 bytes).")
        endif()
        if(_value IN_LIST _mesh_published)
            message(FATAL_ERROR
                "The mesh key file holds a key that was published in the source; "
                "make new keys.")
        endif()
        string(SUBSTRING "${_value}" 0 1 _first)
        string(REPLACE "${_first}" "" _rest "${_value}")
        if(_rest STREQUAL "")
            message(FATAL_ERROR "The mesh key file's ${_name} repeats one digit; make new keys.")
        endif()
        string(REGEX REPLACE "(..)" "0x\\1, " _bytes "${_value}")
        string(REGEX REPLACE ", $" "" _bytes "${_bytes}")
        set(_mesh_${_name}_bytes "${_bytes}")
    endforeach()
    if(_mesh_net_key STREQUAL _mesh_app_key)
        message(FATAL_ERROR "The mesh key file uses one key for both; make two keys.")
    endif()
    set(HIDHOP_GENERATED_DIR "${CMAKE_BINARY_DIR}/hidhop_generated")
    file(MAKE_DIRECTORY "${HIDHOP_GENERATED_DIR}")
    # Written only when it changes, so an unchanged key file rebuilds nothing.
    file(CONFIGURE OUTPUT "${HIDHOP_GENERATED_DIR}/mesh_bench_keys.h" CONTENT
"/* Generated from this bench's mesh key file (-DHIDHOP_MESH_KEYS) at build
 * time, in the build folder. Do not edit or commit. */
#define HIDHOP_MESH_NET_KEY { ${_mesh_net_key_bytes} }
#define HIDHOP_MESH_APP_KEY { ${_mesh_app_key_bytes} }
")
endif()

set(DTC_OVERLAY_FILE "app.overlay")

option(HIDHOP_FIDO2_LAB "Build the experimental FIDO transport (no credentials)" OFF)
if(HIDHOP_FIDO2_LAB)
    list(APPEND CONF_FILE "profiles/fido2-lab.conf")
    if(BOARD STREQUAL "xiao_nrf52840")
        list(APPEND DTC_OVERLAY_FILE "profiles/fido2-xiao.overlay")
        list(APPEND CONF_FILE "profiles/fido2-xiao.conf")
    endif()
    if(BOARD STREQUAL "hidhop_stick_a")
        list(APPEND CONF_FILE "profiles/stick-a-dev.conf")
    endif()
endif()

# Secure element provisioning image (stage A). A separate image on purpose:
# it can write and permanently lock the element's configuration, so it is
# never part of a normal build. Its profile comes last so that it overrides
# the profiles above.
option(HIDHOP_SE_PROVISION "Build the secure element PROVISIONING image (can lock the chip)" OFF)
if(HIDHOP_SE_PROVISION)
    if(NOT BOARD STREQUAL "hidhop_stick_a")
        message(FATAL_ERROR "HIDHOP_SE_PROVISION is for the hidhop_stick_a board only")
    endif()
    list(APPEND CONF_FILE "profiles/stick-a-provision.conf")
    # The one chip the image serves. Its file holds the chip's serial number,
    # which is not published, so it lives outside the repository (or as an
    # ignored *.chip.txt) and is named here. Format and how to fill it in:
    # docs/secure-element/chip.example.txt.
    set(HIDHOP_SE_PROV_CHIP "" CACHE FILEPATH
        "Chip file of the one secure element the provisioning image serves")
    if(NOT HIDHOP_SE_PROV_CHIP OR NOT EXISTS "${HIDHOP_SE_PROV_CHIP}")
        message(FATAL_ERROR
            "HIDHOP_SE_PROVISION needs -DHIDHOP_SE_PROV_CHIP=<chip file> "
            "(format: docs/secure-element/chip.example.txt)")
    endif()
endif()

# Signed build (Stick A): the MCUboot bootloader goes in front of the
# application, checks its ECDSA P-256 signature at every start, and the flash
# layout comes from a fixed Partition Manager file. Everything this needs is
# selected here, so a build without the option is the no-bootloader image it
# always was. See docs/USB-UPDATES.md.
option(HIDHOP_USB_UPDATE "Build Stick A with the signature-checking bootloader" OFF)
if(HIDHOP_USB_UPDATE)
    if(NOT BOARD STREQUAL "hidhop_stick_a")
        message(FATAL_ERROR "HIDHOP_USB_UPDATE is for the hidhop_stick_a board only")
    endif()
    if(HIDHOP_SE_PROVISION)
        message(FATAL_ERROR
            "The provisioning image is built without the bootloader: "
            "do not combine HIDHOP_SE_PROVISION with HIDHOP_USB_UPDATE")
    endif()

    # The signing key is named by the person building and lives outside the
    # repository. There is no default: a build must not pick up a key by
    # accident, and a key inside the source tree is refused so that one can
    # never be committed along with it. The bootloader embeds the public half
    # only; the private half is read by the signing step on this machine.
    set(HIDHOP_SIGNING_KEY "$ENV{HIDHOP_SIGNING_KEY}" CACHE FILEPATH
        "PEM file with the ECDSA P-256 key that signs the application")
    # A build directory remembers its key. If the environment now names a
    # different one, signing with the remembered key would be a silent
    # surprise, so the build stops and asks for a clean directory.
    if(NOT "$ENV{HIDHOP_SIGNING_KEY}" STREQUAL ""
       AND NOT "$ENV{HIDHOP_SIGNING_KEY}" STREQUAL "${HIDHOP_SIGNING_KEY}")
        message(FATAL_ERROR
            "This build directory was configured with the signing key "
            "${HIDHOP_SIGNING_KEY}, but HIDHOP_SIGNING_KEY now names another. "
            "Rebuild with -p always.")
    endif()

    # The bootloader's configuration is child_image/mcuboot.conf and nothing
    # else. The SDK lets a command line replace that file or override single
    # options of the bootloader, which could quietly produce one that does
    # not check signatures; neither is accepted here. The one bootloader
    # option set from outside is the key file, set below.
    if(DEFINED mcuboot_CONF_FILE OR DEFINED CACHE{mcuboot_CONF_FILE})
        message(FATAL_ERROR
            "mcuboot_CONF_FILE would replace the reviewed bootloader "
            "configuration (child_image/mcuboot.conf); remove it.")
    endif()
    get_cmake_property(hidhop_cache_names CACHE_VARIABLES)
    foreach(hidhop_name ${hidhop_cache_names})
        if(hidhop_name MATCHES "^mcuboot_CONFIG_"
           AND NOT hidhop_name STREQUAL "mcuboot_CONFIG_BOOT_SIGNATURE_KEY_FILE")
            message(FATAL_ERROR
                "${hidhop_name} overrides the reviewed bootloader "
                "configuration from the command line. Change "
                "child_image/mcuboot.conf instead, and rebuild with -p always.")
        endif()
    endforeach()
    if(NOT HIDHOP_SIGNING_KEY)
        message(FATAL_ERROR
            "HIDHOP_USB_UPDATE needs a signing key. Pass "
            "-DHIDHOP_SIGNING_KEY=<file> or set the HIDHOP_SIGNING_KEY "
            "environment variable. The development key is kept at "
            "~/.hidhop-keys/stick-a-dev-ecdsa-p256.pem (docs/USB-UPDATES.md).")
    endif()
    get_filename_component(hidhop_key_path "${HIDHOP_SIGNING_KEY}" REALPATH)
    if(NOT EXISTS "${hidhop_key_path}" OR IS_DIRECTORY "${hidhop_key_path}")
        message(FATAL_ERROR "Signing key not found: ${HIDHOP_SIGNING_KEY}")
    endif()
    get_filename_component(hidhop_source_path "${CMAKE_CURRENT_SOURCE_DIR}" REALPATH)
    string(FIND "${hidhop_key_path}/" "${hidhop_source_path}/" hidhop_key_in_tree)
    if(hidhop_key_in_tree EQUAL 0)
        message(FATAL_ERROR
            "The signing key is inside the source tree (${hidhop_key_path}). "
            "Keep signing keys outside the repository.")
    endif()
    set(mcuboot_CONFIG_BOOT_SIGNATURE_KEY_FILE "\"${hidhop_key_path}\"" CACHE STRING
        "Signing key handed to the bootloader build (public half embedded)" FORCE)

    # One source for the version: usb-update/IMAGE_VERSION, or
    # -DHIDHOP_IMAGE_VERSION=x.y.z for a one-off build. The same value is
    # signed into the image header and reported by the firmware.
    if(NOT HIDHOP_IMAGE_VERSION)
        file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/usb-update/IMAGE_VERSION"
             HIDHOP_IMAGE_VERSION LIMIT_COUNT 1)
    endif()
    if(NOT HIDHOP_IMAGE_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
        message(FATAL_ERROR
            "Image version '${HIDHOP_IMAGE_VERSION}' is not major.minor.revision")
    endif()
    file(WRITE "${CMAKE_BINARY_DIR}/hidhop_image_version.conf"
        "# Generated from the image version; do not edit.\n"
        "CONFIG_MCUBOOT_IMGTOOL_SIGN_VERSION=\"${HIDHOP_IMAGE_VERSION}+0\"\n")

    list(APPEND CONF_FILE "profiles/stick-a-usb-update.conf")
    list(APPEND CONF_FILE "${CMAKE_BINARY_DIR}/hidhop_image_version.conf")
    # The overlay for this build leaves the settings partition to the
    # Partition Manager (the reason is in the overlay itself).
    list(REMOVE_ITEM DTC_OVERLAY_FILE "app.overlay")
    list(INSERT DTC_OVERLAY_FILE 0 "usb-update/app.overlay")
    set(PM_STATIC_YML_FILE
        "${CMAKE_CURRENT_SOURCE_DIR}/usb-update/pm_static_hidhop_stick_a.yml")
endif()

# A mesh bench build is a plain bench image. It is never a FIDO2 build, a
# signed Stick A image or the provisioning image: each of those can end up
# on a unit that leaves the bench.
if(HIDHOP_MESH_BENCH AND (HIDHOP_FIDO2_LAB OR HIDHOP_USB_UPDATE OR HIDHOP_SE_PROVISION))
    message(FATAL_ERROR
        "HIDHOP_MESH_BENCH cannot be combined with HIDHOP_FIDO2_LAB, "
        "HIDHOP_USB_UPDATE or HIDHOP_SE_PROVISION.")
endif()

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(hid-hop VERSION 1.0.0)

# The bootloader, the fixed layout and the signing key belong together. A
# configuration that turns the bootloader on by another route would be built
# with a floating layout and the SDK's public sample key, so it is refused.
if((CONFIG_HIDHOP_USB_UPDATE OR CONFIG_BOOTLOADER_MCUBOOT) AND NOT HIDHOP_USB_UPDATE)
    message(FATAL_ERROR
        "The bootloader build is selected only with -DHIDHOP_USB_UPDATE=ON")
endif()
if(HIDHOP_USB_UPDATE)
    set(HIDHOP_APP_VERSION "${HIDHOP_IMAGE_VERSION}")
else()
    set(HIDHOP_APP_VERSION "${PROJECT_VERSION}")
endif()

# Mesh may come in only through the bench option, never from a stray config
# line or a board file.
if(CONFIG_BT_MESH AND NOT HIDHOP_MESH_BENCH)
    message(FATAL_ERROR
        "Bluetooth mesh is enabled without -DHIDHOP_MESH_BENCH=ON. Only a bench "
        "build, with its own keys, may contain it.")
endif()
if(CONFIG_BT_MESH AND (CONFIG_HIDHOP_FIDO2_LAB OR CONFIG_HIDHOP_USB_UPDATE
                       OR CONFIG_HIDHOP_SE_PROVISION))
    message(FATAL_ERROR
        "Bluetooth mesh cannot be built into a FIDO2, signed or provisioning image.")
endif()

# Git commit for build identification, reported by the "info" console
# command. A tree with uncommitted changes or new files is marked "-dirty":
# such an image is not the named commit, and evidence gathered on hardware
# must be able to say so. Taken when CMake configures (every documented build
# uses west build -p always).
execute_process(
    COMMAND git rev-parse --short HEAD
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    OUTPUT_VARIABLE GIT_HASH
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
)
if(NOT GIT_HASH)
    set(GIT_HASH "unknown")
else()
    execute_process(
        COMMAND git status --porcelain --untracked-files=normal
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        OUTPUT_VARIABLE GIT_CHANGES
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET
    )
    if(GIT_CHANGES)
        set(GIT_HASH "${GIT_HASH}-dirty")
    endif()
endif()

# Build timestamp
string(TIMESTAMP BUILD_TIME "%Y-%m-%d %H:%M")

# Pass version info to compiler
target_compile_definitions(app PRIVATE
    APP_VERSION="${HIDHOP_APP_VERSION}"
    APP_GIT_HASH="${GIT_HASH}"
    APP_BUILD_TIME="${BUILD_TIME}"
)

target_sources(app PRIVATE
    src/main.c
    src/device_mode.c
    src/ble_hid_service.c
    src/hid_keyboard.c
    src/hid_mouse.c
    src/hid_consumer.c
    src/protocol.c
    src/security.c
    src/config.c
    src/gpio_control.c
    src/jsonl_serial.c
    src/rc_drive.c
)
target_sources_ifdef(CONFIG_BT_MESH app PRIVATE src/mesh_hid.c)
if(HIDHOP_MESH_BENCH)
    target_include_directories(app PRIVATE "${HIDHOP_GENERATED_DIR}")
endif()

zephyr_library_include_directories(inc)

# Secure element (boards with the ATECC608 on i2c0 only). atecc608_proto.c
# and se_ble_proto.c are also compiled for the host by scripts/check_atecc.sh.
if(CONFIG_HIDHOP_SECURE_ELEMENT)
    target_sources(app PRIVATE
        src/atecc608.c
        src/atecc608_proto.c
        src/se_ble_proto.c
        src/se_service.c
    )
endif()

# Provisioning code exists only in the provisioning image. The normal image
# is built without these files, so it has no code that can form a Write, a
# Lock or a key-creating GenKey. The compiled-in configuration image is
# generated into the build folder from the reviewed template and the chip
# file; the generator stops the build unless the image's SHA-256 and Lock CRC
# equal the values recorded for that chip.
if(CONFIG_HIDHOP_SE_PROVISION)
    if(NOT HIDHOP_SE_PROVISION)
        message(FATAL_ERROR
            "CONFIG_HIDHOP_SE_PROVISION may only be set through -DHIDHOP_SE_PROVISION=ON")
    endif()
    set(SE_PROV_TEMPLATE ${CMAKE_CURRENT_SOURCE_DIR}/docs/secure-element/dev-config-01.template.hex)
    set(SE_PROV_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/se_prov)
    file(MAKE_DIRECTORY ${SE_PROV_GEN_DIR})
    execute_process(
        COMMAND ${PYTHON_EXECUTABLE} -I
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_se_prov_image.py
            ${SE_PROV_TEMPLATE} ${HIDHOP_SE_PROV_CHIP} ${SE_PROV_GEN_DIR}/se_provision_image.h
        RESULT_VARIABLE SE_PROV_IMAGE_FAILED
    )
    if(SE_PROV_IMAGE_FAILED)
        message(FATAL_ERROR "could not generate the provisioning image for ${HIDHOP_SE_PROV_CHIP}")
    endif()
    # A change to either input generates the header again.
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        ${SE_PROV_TEMPLATE} ${HIDHOP_SE_PROV_CHIP})
    target_include_directories(app PRIVATE ${SE_PROV_GEN_DIR})
    target_sources(app PRIVATE
        src/se_provision.c
        src/se_provision_proto.c
    )
endif()

# Dimmable two-colour status light (boards with both LEDs on PWM outputs).
if(CONFIG_HIDHOP_STATUS_LIGHT)
    target_sources(app PRIVATE src/status_light.c src/status_light_logic.c)
endif()

if(CONFIG_HIDHOP_FIDO2_LAB)
    include(cmake/fido2.cmake)
endif()
