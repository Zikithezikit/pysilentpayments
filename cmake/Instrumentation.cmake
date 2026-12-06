# Sanitizers and coverage apply to every target, libsecp256k1 included, so
# they are set as directory options before any target is defined.

if(PYSP_SANITIZE)
  add_compile_options(-fsanitize=${PYSP_SANITIZE} -fno-sanitize-recover=all -fno-omit-frame-pointer)
  add_link_options(-fsanitize=${PYSP_SANITIZE})
endif()

if(PYSP_COVERAGE)
  add_compile_options(--coverage -O0)
  add_link_options(--coverage)
endif()
