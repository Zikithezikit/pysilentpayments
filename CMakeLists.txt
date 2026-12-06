cmake_minimum_required(VERSION 3.25...4.2)

project(pysilentpayments LANGUAGES C CXX)

option(PYSP_WERROR "Treat compiler warnings in our own code as errors" OFF)
option(PYSP_BUILD_TESTS "Build the C++ unit tests" OFF)
option(PYSP_SECP256K1_TESTS "Build libsecp256k1's own tests, as configured here" OFF)
option(PYSP_BUILD_FUZZERS "Build the libFuzzer harnesses (needs Clang)" OFF)
option(PYSP_COVERAGE "Instrument the core for gcov" OFF)
set(PYSP_SANITIZE "" CACHE STRING "Sanitizers to build with, e.g. address,undefined")

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
# Link the MSVC runtime statically. Python ships vcruntime140.dll but not
# msvcp140.dll, and a wheel that bundles its own copy can clash with another
# package's.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

if(PYSP_BUILD_TESTS OR PYSP_SECP256K1_TESTS)
  enable_testing()
endif()

list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")
include(Instrumentation)
include(Hardening)
include(Warnings)
include(Secp256k1)

add_subdirectory(src/core)

if(SKBUILD)
  add_subdirectory(src/bindings)
endif()

if(PYSP_BUILD_TESTS)
  add_subdirectory(tests/cpp)
endif()

if(PYSP_BUILD_FUZZERS)
  add_subdirectory(fuzz)
endif()
