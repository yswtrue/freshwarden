# Project-level configuration.
cmake_minimum_required(VERSION 3.14)
project(freshwarden LANGUAGES CXX)

# The name of the executable created for the application. Change this to change
# the on-disk name of your application.
set(BINARY_NAME "freshwarden")

# Explicitly opt in to modern CMake behaviors to avoid warnings with recent
# versions of CMake.
cmake_policy(VERSION 3.14...3.25)

# Define build configuration option.
get_property(IS_MULTICONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(IS_MULTICONFIG)
  set(CMAKE_CONFIGURATION_TYPES "Debug;Profile;Release"
    CACHE STRING "" FORCE)
else()
  if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "Debug" CACHE
      STRING "Flutter build mode" FORCE)
    set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS
      "Debug" "Profile" "Release")
  endif()
endif()
# Define settings for the Profile build mode.
set(CMAKE_EXE_LINKER_FLAGS_PROFILE "${CMAKE_EXE_LINKER_FLAGS_RELEASE}")
set(CMAKE_SHARED_LINKER_FLAGS_PROFILE "${CMAKE_SHARED_LINKER_FLAGS_RELEASE}")
set(CMAKE_C_FLAGS_PROFILE "${CMAKE_C_FLAGS_RELEASE}")
set(CMAKE_CXX_FLAGS_PROFILE "${CMAKE_CXX_FLAGS_RELEASE}")

# Use Unicode for all projects.
add_definitions(-DUNICODE -D_UNICODE)

# Compilation settings that should be applied to most targets.
#
# Be cautious about adding new options here, as plugins use this function by
# default. In most cases, you should add new options to specific targets instead
# of modifying this function.
function(APPLY_STANDARD_SETTINGS TARGET)
  target_compile_features(${TARGET} PUBLIC cxx_std_17)
  target_compile_options(${TARGET} PRIVATE /W4 /WX /wd4100)
  target_compile_options(${TARGET} PRIVATE /EHsc)
  target_compile_definitions(${TARGET} PRIVATE "_HAS_EXCEPTIONS=0")
  target_compile_definitions(${TARGET} PRIVATE "$<$<CONFIG:Debug>:_DEBUG>")
endfunction()

# Flutter library and tool build rules.
set(FLUTTER_MANAGED_DIR "${CMAKE_CURRENT_SOURCE_DIR}/flutter")
add_subdirectory(${FLUTTER_MANAGED_DIR})

# Application build; see runner/CMakeLists.txt.
add_subdirectory("runner")


# Generated plugin build rules, which manage building the plugins and adding
# them to the application.
include(flutter/generated_plugins.cmake)

# Build and bundle fw-frb Rust shared library, fw-agent, and fw CLI alongside the Windows executable.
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
set(FW_CARGO_PROFILE_EXPR "$<IF:$<CONFIG:Debug>,debug,release>")
set(FW_FRB_LIB_PATH "${FW_CARGO_TARGET_ROOT}/${FW_CARGO_PROFILE_EXPR}/fw_frb.dll")
set(FW_AGENT_BIN_PATH "${FW_CARGO_TARGET_ROOT}/${FW_CARGO_PROFILE_EXPR}/fw-agent.exe")
set(FW_CLI_BIN_PATH "${FW_CARGO_TARGET_ROOT}/${FW_CARGO_PROFILE_EXPR}/fw.exe")

option(FW_SKIP_CARGO_BUILD "Skip invoking cargo during CMake build (use prebuilt Rust artifacts)" OFF)
set(FW_SKIP_CARGO_ENV "$ENV{FW_SKIP_CARGO_BUILD}")
if(FW_SKIP_CARGO_BUILD OR (DEFINED ENV{FW_SKIP_CARGO_BUILD} AND NOT FW_SKIP_CARGO_ENV STREQUAL "" AND NOT FW_SKIP_CARGO_ENV STREQUAL "0"))
  message(STATUS "Skipping cargo build for fw-frb, fw-agent, and fw (FW_SKIP_CARGO_BUILD is set)")
else()
  find_program(CARGO_EXECUTABLE cargo REQUIRED)
  add_custom_target(fw_frb_build ALL
    COMMAND "${CARGO_EXECUTABLE}" build -p fw-frb -p fw-agent -p fw-cli "$<$<NOT:$<CONFIG:Debug>>:--release>"
    BYPRODUCTS "${FW_FRB_LIB_PATH}" "${FW_AGENT_BIN_PATH}" "${FW_CLI_BIN_PATH}"
    COMMAND_EXPAND_LISTS
    WORKING_DIRECTORY "${FW_WORKSPACE_ROOT}"
    COMMENT "Building fw-frb, fw-agent, and fw Rust artifacts"
    VERBATIM
  )
  add_dependencies(${BINARY_NAME} fw_frb_build)
endif()


# === Installation ===
# Support files are copied into place next to the executable, so that it can
# run in place. This is done instead of making a separate bundle (as on Linux)
# so that building and running from within Visual Studio will work.
set(BUILD_BUNDLE_DIR "$<TARGET_FILE_DIR:${BINARY_NAME}>")
# Make the "install" step default, as it's required to run.
set(CMAKE_VS_INCLUDE_INSTALL_TO_DEFAULT_BUILD 1)
if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
  set(CMAKE_INSTALL_PREFIX "${BUILD_BUNDLE_DIR}" CACHE PATH "..." FORCE)
endif()

set(INSTALL_BUNDLE_DATA_DIR "${CMAKE_INSTALL_PREFIX}/data")
set(INSTALL_BUNDLE_LIB_DIR "${CMAKE_INSTALL_PREFIX}")

install(TARGETS ${BINARY_NAME} RUNTIME DESTINATION "${CMAKE_INSTALL_PREFIX}"
  COMPONENT Runtime)

install(FILES "${FLUTTER_ICU_DATA_FILE}" DESTINATION "${INSTALL_BUNDLE_DATA_DIR}"
  COMPONENT Runtime)

install(FILES "${FLUTTER_LIBRARY}" DESTINATION "${INSTALL_BUNDLE_LIB_DIR}"
  COMPONENT Runtime)

install(FILES "${FW_FRB_LIB_PATH}" DESTINATION "${INSTALL_BUNDLE_LIB_DIR}"
  COMPONENT Runtime)

install(PROGRAMS "${FW_AGENT_BIN_PATH}" DESTINATION "${INSTALL_BUNDLE_LIB_DIR}"
  COMPONENT Runtime)

install(PROGRAMS "${FW_CLI_BIN_PATH}" DESTINATION "${INSTALL_BUNDLE_LIB_DIR}"
  COMPONENT Runtime)

if(PLUGIN_BUNDLED_LIBRARIES)
  install(FILES "${PLUGIN_BUNDLED_LIBRARIES}"
    DESTINATION "${INSTALL_BUNDLE_LIB_DIR}"
    COMPONENT Runtime)
endif()

# Copy the native assets provided by the hook/build.dart from all packages.
set(NATIVE_ASSETS_DIR "${PROJECT_BUILD_DIR}native_assets/windows/")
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
install(FILES "${AOT_LIBRARY}" DESTINATION "${INSTALL_BUNDLE_DATA_DIR}"
  CONFIGURATIONS Profile;Release
  COMPONENT Runtime)
