cmake_minimum_required(VERSION 3.22.1)
project(freshwarden_ffi_jni LANGUAGES C)

set(FW_FFI_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../core/crates/fw-ffi/include")
if(NOT EXISTS "${FW_FFI_INCLUDE_DIR}/freshwarden_ffi.h")
    message(FATAL_ERROR "freshwarden_ffi.h not found at ${FW_FFI_INCLUDE_DIR}")
endif()

if(DEFINED FW_FFI_PREBUILT_DIR)
    set(FW_FFI_STATIC_LIB "${FW_FFI_PREBUILT_DIR}/${ANDROID_ABI}/libfw_ffi.a")
else()
    set(FW_FFI_STATIC_LIB "${CMAKE_CURRENT_SOURCE_DIR}/src/main/rust-libs/${ANDROID_ABI}/libfw_ffi.a")
endif()

if(NOT EXISTS "${FW_FFI_STATIC_LIB}")
    message(FATAL_ERROR
        "Prebuilt static library missing: ${FW_FFI_STATIC_LIB}. "
        "Run packaging/android/build-android.sh --abi ${ANDROID_ABI} first.")
endif()

add_library(fw_ffi_static STATIC IMPORTED GLOBAL)
set_target_properties(fw_ffi_static PROPERTIES
    IMPORTED_LOCATION "${FW_FFI_STATIC_LIB}"
)

add_library(fw_ffi SHARED
    src/main/cpp/fw_ffi_jni.c
)

target_include_directories(fw_ffi PRIVATE "${FW_FFI_INCLUDE_DIR}")

target_compile_options(fw_ffi PRIVATE
    -Wall
    -Wextra
    -Werror
    -fvisibility=hidden
    -ffunction-sections
    -fdata-sections
)

target_link_options(fw_ffi PRIVATE
    -Wl,--gc-sections
    -Wl,-z,max-page-size=16384
)

target_link_libraries(fw_ffi PRIVATE
    fw_ffi_static
    log
    dl
    m
)
