# Warning flags for our own targets. libsecp256k1 and nanobind keep theirs.

add_library(pysp_warnings INTERFACE)

if(MSVC)
  target_compile_options(pysp_warnings INTERFACE /W4 /permissive-)
  if(PYSP_WERROR)
    target_compile_options(pysp_warnings INTERFACE /WX)
  endif()
else()
  target_compile_options(pysp_warnings INTERFACE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wsign-conversion
    -Wshadow
    -Wold-style-cast
    -Wcast-qual
    -Wformat=2
    -Wnull-dereference
    -Wimplicit-fallthrough
    -Wundef
  )
  if(PYSP_WERROR)
    target_compile_options(pysp_warnings INTERFACE -Werror)
  endif()
endif()
