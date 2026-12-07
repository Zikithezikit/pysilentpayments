#pragma once

#include "core/status.hpp"

namespace sp {

// Creates the process-wide libsecp256k1 context, randomizes it with 32 bytes
// from the OS and checks that the illegal-argument callback is in place.
// Called once when the Python module is imported; later calls do nothing.
// After that the context is only read, so every other function is thread-safe.
[[nodiscard]] Status context_init() noexcept;

}  // namespace sp
