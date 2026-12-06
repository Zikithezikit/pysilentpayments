#pragma once

#include <cstdint>

namespace sp {

// Every core function that can fail returns one of these. The binding turns
// anything but Ok into a Python exception.
enum class Status : std::uint8_t {
    Ok = 0,
    InvalidLength,
    RandomnessUnavailable,
    Internal,
};

}  // namespace sp
