#pragma once

#include <cstddef>

namespace sp {

// Per-group recipient limit of BIP-352. Must equal
// SECP256K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT; secp.cpp checks that.
inline constexpr std::size_t K_MAX = 2323;

inline constexpr std::size_t SECRET_KEY_SIZE = 32;
inline constexpr std::size_t COMPRESSED_PUBKEY_SIZE = 33;
// A label is a compressed point; its tweak is a scalar.
inline constexpr std::size_t LABEL_SIZE = COMPRESSED_PUBKEY_SIZE;
inline constexpr std::size_t TWEAK_SIZE = 32;

// BIP-352, "Address encoding": the limit recommended for decoders, so that
// later versions can carry more data.
inline constexpr std::size_t MAX_ADDRESS_LENGTH = 1023;

}  // namespace sp
