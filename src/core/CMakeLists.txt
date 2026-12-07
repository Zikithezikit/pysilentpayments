add_library(pysp_core STATIC
  address.cpp
  bech32m.cpp
  hash160.cpp
  inputs.cpp
  os_random.cpp
  secp.cpp
  secure.cpp
)

target_include_directories(pysp_core PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(pysp_core PUBLIC secp256k1 PRIVATE pysp_warnings)

# The core is written without exceptions and RTTI.
if(MSVC)
  string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
  target_compile_options(pysp_core PRIVATE /GR-)
  target_compile_definitions(pysp_core PRIVATE _HAS_EXCEPTIONS=0 WIN32_LEAN_AND_MEAN NOMINMAX)
  target_link_libraries(pysp_core PRIVATE bcrypt)
else()
  target_compile_options(pysp_core PRIVATE -fno-exceptions -fno-rtti)
endif()
