# doctest is a single header, pinned by commit (v2.5.3) and checked by hash.
set(doctest_commit 2d0a9359a60c51affe2a9bebb1be1dca47868151)
set(doctest_dir "${CMAKE_BINARY_DIR}/_deps/doctest")
file(DOWNLOAD
  "https://raw.githubusercontent.com/doctest/doctest/${doctest_commit}/doctest/doctest.h"
  "${doctest_dir}/doctest/doctest.h"
  EXPECTED_HASH SHA256=cfd518a3ef90f67e1f3ba514df23fb3627437de1a2feeba78cf5062a40021421
  TLS_VERIFY ON
)

add_executable(core_tests
  main.cpp
  test_address.cpp
  test_bech32m.cpp
  test_context.cpp
  test_hash160.cpp
  test_inputs.cpp
  test_labels.cpp
  test_os_random.cpp
  test_receiver.cpp
  test_secure.cpp
  test_sender.cpp
)
target_include_directories(core_tests SYSTEM PRIVATE "${doctest_dir}")
target_link_libraries(core_tests PRIVATE pysp_core pysp_warnings)

add_test(NAME core_tests COMMAND core_tests)

# The core before its context exists, in a process of its own.
add_executable(core_tests_uninitialized main.cpp test_uninitialized.cpp)
target_include_directories(core_tests_uninitialized SYSTEM PRIVATE "${doctest_dir}")
target_link_libraries(core_tests_uninitialized PRIVATE pysp_core pysp_warnings)
add_test(NAME core_tests_uninitialized COMMAND core_tests_uninitialized)
