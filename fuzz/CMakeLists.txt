# libFuzzer harnesses for the parsers, key matching and the scan of the core. Configure
# with Clang and
#
#   -DPYSP_BUILD_FUZZERS=ON -DPYSP_SANITIZE=fuzzer-no-link,address,undefined
#
# so that the core and libsecp256k1 are instrumented too. scripts/fuzz.sh does
# that and runs each harness for a while.
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "The fuzz harnesses need Clang, for libFuzzer")
endif()

foreach(harness decode_address extract_input_key match_secret_key p2pkh_script_sig
               scan_outputs taproot_witness)
  add_executable(fuzz_${harness} ${harness}.cpp)
  target_link_libraries(fuzz_${harness} PRIVATE pysp_core pysp_warnings)
  target_link_options(fuzz_${harness} PRIVATE -fsanitize=fuzzer)
endforeach()
