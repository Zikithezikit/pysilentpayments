#pragma once

#include <cstddef>

namespace sp {

// Per-group recipient limit of BIP-352. Must equal
// SECP256K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT; secp.cpp checks that.
inline constexpr std::size_t K_MAX = 2323;

inline constexpr std::size_t SECRET_KEY_SIZE = 32;
inline constexpr std::size_t COMPRESSED_PUBKEY_SIZE = 33;

}  // namespace sp
