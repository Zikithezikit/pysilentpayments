# Hardening flags for every target, libsecp256k1 included. Each flag is probed,
# because support depends on the compiler and the target architecture.

include(CheckCCompilerFlag)
include(CheckLinkerFlag)

function(pysp_add_compile_flag_if_supported flag)
  string(MAKE_C_IDENTIFIER "PYSP_HAS${flag}" var)
  # Clang only warns about a flag it ignores on the target (-Wunused-command-line-argument).
  set(CMAKE_REQUIRED_FLAGS -Werror)
  check_c_compiler_flag("${flag}" ${var})
  if(${var})
    add_compile_options("${flag}")
  endif()
endfunction()

function(pysp_add_link_flag_if_supported flag)
  string(MAKE_C_IDENTIFIER "PYSP_LINKS${flag}" var)
  check_linker_flag(C "${flag}" ${var})
  if(${var})
    add_link_options("${flag}")
  endif()
endfunction()

if(MSVC)
  add_compile_options(/guard:cf)
  add_link_options(/guard:cf)
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|x86_64)$")
    add_link_options(/CETCOMPAT)
  endif()
  return()
endif()

pysp_add_compile_flag_if_supported(-fstack-protector-strong)
pysp_add_compile_flag_if_supported(-fstack-clash-protection)
pysp_add_compile_flag_if_supported(-fcf-protection=full)
# Not on Apple targets: with Apple Clang 21 on arm64 a thrown C++ exception is
# no longer caught in code built with this flag, and the process aborts.
# Pointer authentication on Apple platforms belongs to the arm64e ABI.
if(NOT APPLE)
  pysp_add_compile_flag_if_supported(-mbranch-protection=standard)
endif()

# _FORTIFY_SOURCE needs optimization and gets in the way of the sanitizers.
# Some distributions predefine it, hence the -U.
if(NOT PYSP_SANITIZE AND NOT PYSP_COVERAGE)
  add_compile_options("$<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE;-D_FORTIFY_SOURCE=3>")
endif()

pysp_add_link_flag_if_supported(-Wl,-z,relro)
pysp_add_link_flag_if_supported(-Wl,-z,now)
pysp_add_link_flag_if_supported(-Wl,-z,noexecstack)
