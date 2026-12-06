#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "core/keys.hpp"

namespace sp {

inline constexpr std::size_t HASH160_SIZE = 20;

// HASH160 of a compressed public key: RIPEMD-160(SHA-256(key)), the hash in
// P2PKH and P2WPKH scripts. libsecp256k1 exports neither hash, so both are
// implemented here, for this one input size. The input is public, so nothing
// here needs to run in constant time.
void hash160(PublicKeyView key, std::span<std::uint8_t, HASH160_SIZE> out) noexcept;

}  // namespace sp
