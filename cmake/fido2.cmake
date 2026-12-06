# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

find_program(RUSTUP_EXECUTABLE rustup REQUIRED)
set(HIDHOP_RUST_TOOLCHAIN "stable" CACHE STRING "Rustup toolchain with the Cortex-M4 target installed")
execute_process(COMMAND ${RUSTUP_EXECUTABLE} which --toolchain ${HIDHOP_RUST_TOOLCHAIN} rustc
    OUTPUT_VARIABLE FIDO_RUSTC OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
set(FIDO_MANIFEST "${CMAKE_CURRENT_SOURCE_DIR}/fido/Cargo.toml")
set(FIDO_TARGET_DIR "${CMAKE_CURRENT_BINARY_DIR}/rust-fido")
if(CONFIG_FP_HARDABI)
    set(FIDO_ARCH "thumbv7em-none-eabihf")
else()
    set(FIDO_ARCH "thumbv7em-none-eabi")
endif()
set(FIDO_ARCHIVE "${FIDO_TARGET_DIR}/${FIDO_ARCH}/release/libhidhop_fido_ffi.a")
file(GLOB_RECURSE FIDO_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/fido/*.rs" "${CMAKE_CURRENT_SOURCE_DIR}/fido/*/Cargo.toml")
add_custom_command(OUTPUT "${FIDO_ARCHIVE}"
    COMMAND ${CMAKE_COMMAND} -E env "CARGO_TARGET_DIR=${FIDO_TARGET_DIR}"
        "RUSTC=${FIDO_RUSTC}"
        "RUSTFLAGS=-C relocation-model=static -C target-cpu=cortex-m4"
        ${RUSTUP_EXECUTABLE} run ${HIDHOP_RUST_TOOLCHAIN} cargo build --manifest-path "${FIDO_MANIFEST}"
        --locked --release --target ${FIDO_ARCH} -p hidhop-fido-ffi
    DEPENDS ${FIDO_SOURCES} "${FIDO_MANIFEST}" "${CMAKE_CURRENT_SOURCE_DIR}/fido/Cargo.lock"
    VERBATIM)
add_custom_target(hidhop_fido_rust DEPENDS "${FIDO_ARCHIVE}")
add_library(hidhop_fido STATIC IMPORTED GLOBAL)
set_target_properties(hidhop_fido PROPERTIES IMPORTED_LOCATION "${FIDO_ARCHIVE}")
add_dependencies(hidhop_fido hidhop_fido_rust)
target_sources(app PRIVATE src/fido2_usb.c src/fido_log_store.c src/fido_slots.c src/fido_slots_gatt.c)
target_link_libraries(app PUBLIC hidhop_fido)
