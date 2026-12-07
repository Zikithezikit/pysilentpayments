#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "core/status.hpp"

namespace sp {

// Largest request getentropy() accepts.
inline constexpr std::size_t OS_RANDOM_MAX = 256;

// Fills out with bytes from the operating system's generator.
[[nodiscard]] Status os_random(std::span<std::uint8_t> out) noexcept;

}  // namespace sp
