#pragma once

#include <cstdint>
#include <span>

#include "core/limits.hpp"
#include "core/status.hpp"

namespace sp {

using PublicKeyView = std::span<const std::uint8_t, COMPRESSED_PUBKEY_SIZE>;
using SecretKeyView = std::span<const std::uint8_t, SECRET_KEY_SIZE>;

// Ok if the bytes are the compressed encoding of a point on the curve.
[[nodiscard]] Status check_public_key(PublicKeyView key) noexcept;

}  // namespace sp
