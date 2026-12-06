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

// Consensus limit on the size of a script (MAX_SCRIPT_SIZE in Bitcoin Core's
// script/script.h). A longer scriptSig or scriptPubKey cannot be spent.
inline constexpr std::size_t MAX_SCRIPT_SIZE = 10000;
// BIP-141: a block weighs at most 4,000,000 units and a witness byte weighs
// one, so this bounds the number of items in a witness and the size of each.
inline constexpr std::size_t MAX_WITNESS_SIZE = 4000000;

}  // namespace sp
