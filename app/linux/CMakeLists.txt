# Project-level configuration.
cmake_minimum_required(VERSION 3.13)
project(runner LANGUAGES CXX)

# The name of the executable created for the application. Change this to change
# the on-disk name of your application.
set(BINARY_NAME "freshwarden")
# The unique GTK application identifier for this application. See:
# https://wiki.gnome.org/HowDoI/ChooseApplicationID
set(APPLICATION_ID "com.freshwarden.FreshWarden")

# Explicitly opt in to modern CMake behaviors to avoid warnings with recent
# versions of CMake.
cmake_policy(SET CMP0063 NEW)

# Load bundled libraries from the lib/ directory relative to the binary.
set(CMAKE_INSTALL_RPATH "$ORIGIN/lib")

# Root filesystem for cross-building.
if(FLUTTER_TARGET_PLATFORM_SYSROOT)
  set(CMAKE_SYSROOT ${FLUTTER_TARGET_PLATFORM_SYSROOT})
  set(CMAKE_FIND_ROOT_PATH ${CMAKE_SYSROOT})
  set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
  set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
  set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
  set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
endif()

# Define build configuration options.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE "Debug" CACHE
    STRING "Flutter build mode" FORCE)
  set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS
    "Debug" "Profile" "Release")
endif()

# Compilation settings that should be applied to most targets.
#
# Be cautious about adding new options here, as plugins use this function by
# default. In most cases, you should add new options to specific targets instead
# of modifying this function.
function(APPLY_STANDARD_SETTINGS TARGET)
  target_compile_features(${TARGET} PUBLIC cxx_std_14)
  target_compile_options(${TARGET} PRIVATE -Wall -Werror)
  target_compile_options(${TARGET} PRIVATE "$<$<NOT:$<CONFIG:Debug>>:-O3>")
  target_compile_definitions(${TARGET} PRIVATE "$<$<NOT:$<CONFIG:Debug>>:NDEBUG>")
endfunction()

# Flutter library and tool build rules.
set(FLUTTER_MANAGED_DIR "${CMAKE_CURRENT_SOURCE_DIR}/flutter")
add_subdirectory(${FLUTTER_MANAGED_DIR})

# System-level dependencies.
find_package(PkgConfig REQUIRED)
pkg_check_modules(GTK REQUIRED IMPORTED_TARGET gtk+-3.0)

# Application build; see runner/CMakeLists.txt.
add_subdirectory("runner")

# Run the Flutter tool portions of the build. This must not be removed.
add_dependencies(${BINARY_NAME} flutter_assemble)

# Only the install-generated bundle's copy of the executable will launch
# correctly, since the resources must in the right relative locations. To avoid
# people trying to run the unbundled copy, put it in a subdirectory instead of
# the default top-level location.
set_target_properties(${BINARY_NAME}
  PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/intermediates_do_not_run"
)


# Generated plugin build rules, which manage building the plugins and adding
# them to the application.
include(flutter/generated_plugins.cmake)

# Upstream hotkey_manager_linux 0.2.0 triggers -Wsometimes-uninitialized under Clang 21+.
if(TARGET hotkey_manager_linux_plugin)
  target_compile_options(hotkey_manager_linux_plugin PRIVATE -Wno-sometimes-uninitialized)
endif()

# Upstream tray_manager triggers -Wdeprecated-declarations against libayatana-appindicator3 on Ubuntu 24.04+.
if(TARGET tray_manager_plugin)
  target_compile_options(tray_manager_plugin PRIVATE -Wno-deprecated-declarations)
endif()

# Build and bundle fw-frb Rust shared library, fw-agent, and fw CLI alongside the Linux executable.
set(FW_WORKSPACE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")
if(DEFINED ENV{CARGO_TARGET_DIR} AND NOT "$ENV{CARGO_TARGET_DIR}" STREQUAL "")
  if(IS_ABSOLUTE "$ENV{CARGO_TARGET_DIR}")
    set(FW_CARGO_TARGET_ROOT "$ENV{CARGO_TARGET_DIR}")
  else()
    set(FW_CARGO_TARGET_ROOT "${FW_WORKSPACE_ROOT}/$ENV{CARGO_TARGET_DIR}")
  endif()
else()
  set(FW_CARGO_TARGET_ROOT "${FW_WORKSPACE_ROOT}/target")
endif()
set(FW_FRB_LIB_NAME "libfw_frb.so")
set(FW_AGENT_BIN_NAME "fw-agent")
set(FW_CLI_BIN_NAME "fw")
if(CMAKE_BUILD_TYPE MATCHES "Debug")
  set(FW_CARGO_PROFILE_DIR "debug")
  set(FW_CARGO_FLAGS)
else()
  set(FW_CARGO_PROFILE_DIR "release")
  set(FW_CARGO_FLAGS --release)
endif()
set(FW_FRB_LIB_PATH "${FW_CARGO_TARGET_ROOT}/${FW_CARGO_PROFILE_DIR}/${FW_FRB_LIB_NAME}")
set(FW_AGENT_BIN_PATH "${FW_CARGO_TARGET_ROOT}/${FW_CARGO_PROFILE_DIR}/${FW_AGENT_BIN_NAME}")
set(FW_CLI_BIN_PATH "${FW_CARGO_TARGET_ROOT}/${FW_CARGO_PROFILE_DIR}/${FW_CLI_BIN_NAME}")

option(FW_SKIP_CARGO_BUILD "Skip invoking cargo during CMake build (use prebuilt Rust artifacts)" OFF)
set(FW_SKIP_CARGO_ENV "$ENV{FW_SKIP_CARGO_BUILD}")
if(FW_SKIP_CARGO_BUILD OR (DEFINED ENV{FW_SKIP_CARGO_BUILD} AND NOT FW_SKIP_CARGO_ENV STREQUAL "" AND NOT FW_SKIP_CARGO_ENV STREQUAL "0"))
  message(STATUS "Skipping cargo build for fw-frb, fw-agent, and fw (FW_SKIP_CARGO_BUILD is set)")
else()
  find_program(CARGO_EXECUTABLE cargo REQUIRED)
  add_custom_target(fw_frb_build ALL
    COMMAND "${CARGO_EXECUTABLE}" build -p fw-frb -p fw-agent -p fw-cli ${FW_CARGO_FLAGS}
    WORKING_DIRECTORY "${FW_WORKSPACE_ROOT}"
    BYPRODUCTS "${FW_FRB_LIB_PATH}" "${FW_AGENT_BIN_PATH}" "${FW_CLI_BIN_PATH}"
    COMMENT "Building fw-frb, fw-agent, and fw Rust artifacts (${FW_CARGO_PROFILE_DIR})"
    VERBATIM
  )
  add_dependencies(${BINARY_NAME} fw_frb_build)
endif()

# === Installation ===
# By default, "installing" just makes a relocatable bundle in the build
# directory.
set(BUILD_BUNDLE_DIR "${PROJECT_BINARY_DIR}/bundle")
if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
  set(CMAKE_INSTALL_PREFIX "${BUILD_BUNDLE_DIR}" CACHE PATH "..." FORCE)
endif()

# Start with a clean build bundle directory every time.
install(CODE "
  file(REMOVE_RECURSE \"${BUILD_BUNDLE_DIR}/\")
  " COMPONENT Runtime)

set(INSTALL_BUNDLE_DATA_DIR "${CMAKE_INSTALL_PREFIX}/data")
set(INSTALL_BUNDLE_LIB_DIR "${CMAKE_INSTALL_PREFIX}/lib")

install(TARGETS ${BINARY_NAME} RUNTIME DESTINATION "${CMAKE_INSTALL_PREFIX}"
  COMPONENT Runtime)

install(FILES "${FLUTTER_ICU_DATA_FILE}" DESTINATION "${INSTALL_BUNDLE_DATA_DIR}"
  COMPONENT Runtime)

install(FILES "${FLUTTER_LIBRARY}" DESTINATION "${INSTALL_BUNDLE_LIB_DIR}"
  COMPONENT Runtime)

install(FILES "${FW_FRB_LIB_PATH}" DESTINATION "${INSTALL_BUNDLE_LIB_DIR}"
  COMPONENT Runtime)

install(PROGRAMS "${FW_AGENT_BIN_PATH}" DESTINATION "${CMAKE_INSTALL_PREFIX}"
  COMPONENT Runtime)

install(PROGRAMS "${FW_CLI_BIN_PATH}" DESTINATION "${CMAKE_INSTALL_PREFIX}"
  COMPONENT Runtime)

foreach(bundled_library ${PLUGIN_BUNDLED_LIBRARIES})
  install(FILES "${bundled_library}"
    DESTINATION "${INSTALL_BUNDLE_LIB_DIR}"
    COMPONENT Runtime)
endforeach(bundled_library)

# Copy the native assets provided by the hook/build.dart from all packages.
set(NATIVE_ASSETS_DIR "${PROJECT_BUILD_DIR}native_assets/linux/")
install(DIRECTORY "${NATIVE_ASSETS_DIR}"
   DESTINATION "${INSTALL_BUNDLE_LIB_DIR}"
   COMPONENT Runtime)

# Fully re-copy the assets directory on each build to avoid having stale files
# from a previous install.
set(FLUTTER_ASSET_DIR_NAME "flutter_assets")
install(CODE "
  file(REMOVE_RECURSE \"${INSTALL_BUNDLE_DATA_DIR}/${FLUTTER_ASSET_DIR_NAME}\")
  " COMPONENT Runtime)
install(DIRECTORY "${PROJECT_BUILD_DIR}/${FLUTTER_ASSET_DIR_NAME}"
  DESTINATION "${INSTALL_BUNDLE_DATA_DIR}" COMPONENT Runtime)

# Install the AOT library on non-Debug builds only.
if(NOT CMAKE_BUILD_TYPE MATCHES "Debug")
  install(FILES "${AOT_LIBRARY}" DESTINATION "${INSTALL_BUNDLE_LIB_DIR}"
    COMPONENT Runtime)
endif()
