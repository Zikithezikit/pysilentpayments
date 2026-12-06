# libsecp256k1 is built from source as a static library with hidden symbols.
# The sources come from scripts/fetch_secp256k1.py (or from the sdist), pinned
# by commit in extern/secp256k1.json.

set(secp256k1_dir "${PROJECT_SOURCE_DIR}/extern/secp256k1")

file(READ "${PROJECT_SOURCE_DIR}/extern/secp256k1.json" secp256k1_pin)
string(JSON secp256k1_commit GET "${secp256k1_pin}" commit)

if(NOT EXISTS "${secp256k1_dir}/.commit")
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  execute_process(
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/scripts/fetch_secp256k1.py"
    RESULT_VARIABLE fetch_result
  )
  if(fetch_result)
    message(FATAL_ERROR "Could not fetch libsecp256k1. Run scripts/fetch_secp256k1.py by hand.")
  endif()
endif()

file(STRINGS "${secp256k1_dir}/.commit" secp256k1_present LIMIT_COUNT 1)
if(NOT secp256k1_present STREQUAL secp256k1_commit)
  message(FATAL_ERROR
    "extern/secp256k1 is at ${secp256k1_present}, but ${secp256k1_commit} is pinned. "
    "Run scripts/fetch_secp256k1.py."
  )
endif()

block()
  set(BUILD_SHARED_LIBS OFF)
  set(SECP256K1_INSTALL OFF)
  set(SECP256K1_ENABLE_API_VISIBILITY_ATTRIBUTES OFF)
  set(SECP256K1_ENABLE_MODULE_SILENTPAYMENTS ON)
  set(SECP256K1_ENABLE_MODULE_EXTRAKEYS ON)
  # The light-client helper multiplies by the scan key through secp256k1_ecdh.
  set(SECP256K1_ENABLE_MODULE_ECDH ON)
  set(SECP256K1_ENABLE_MODULE_SCHNORRSIG OFF)
  set(SECP256K1_ENABLE_MODULE_MUSIG OFF)
  set(SECP256K1_ENABLE_MODULE_ELLSWIFT OFF)
  set(SECP256K1_ENABLE_MODULE_RECOVERY OFF)
  set(SECP256K1_BUILD_TESTS ${PYSP_SECP256K1_TESTS})
  set(SECP256K1_BUILD_EXHAUSTIVE_TESTS ${PYSP_SECP256K1_TESTS})
  set(SECP256K1_BUILD_BENCHMARK OFF)
  set(SECP256K1_BUILD_CTIME_TESTS OFF)
  set(SECP256K1_BUILD_EXAMPLES OFF)
  set(SECP256K1_VALGRIND OFF)
  # Only the library is built, unless its tests were asked for.
  set(exclude EXCLUDE_FROM_ALL)
  if(PYSP_SECP256K1_TESTS)
    set(exclude "")
  endif()
  add_subdirectory("${secp256k1_dir}" extern/secp256k1 ${exclude} SYSTEM)
endblock()
