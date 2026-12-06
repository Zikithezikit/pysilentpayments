find_package(Python 3.12 REQUIRED
  COMPONENTS Interpreter Development.Module
  OPTIONAL_COMPONENTS Development.SABIModule
)
find_package(nanobind CONFIG REQUIRED)

# One abi3 wheel covers CPython 3.12 and newer. The free-threaded build has no
# stable ABI, so nanobind ignores STABLE_ABI there.
nanobind_add_module(_native STABLE_ABI FREE_THREADED NB_STATIC LTO
  module.cpp
)

target_link_libraries(_native PRIVATE pysp_core pysp_warnings)
target_compile_definitions(_native PRIVATE PYSP_VERSION="${SKBUILD_PROJECT_VERSION_FULL}")

# Our warning set is not meant for nanobind's and Python's headers.
target_include_directories(_native SYSTEM PRIVATE "${NB_DIR}/include" ${Python_INCLUDE_DIRS})

install(TARGETS _native LIBRARY DESTINATION pysilentpayments)
