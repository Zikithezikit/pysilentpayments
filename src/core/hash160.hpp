#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "core/keys.hpp"

namespace sp {

inline constexpr std::size_t HASH160_SIZE = 20;
// OP_0 <20-byte key hash>: a P2WPKH scriptPubKey, and the redeem script of a
// P2SH-P2WPKH output.
inline constexpr std::size_t P2WPKH_SCRIPT_SIZE = 2 + HASH160_SIZE;

using P2wpkhScriptView = std::span<const std::uint8_t, P2WPKH_SCRIPT_SIZE>;

// HASH160 of a compressed public key: RIPEMD-160(SHA-256(key)), the hash in
// P2PKH and P2WPKH scripts. libsecp256k1 exports neither hash, so both are
// implemented here, for the two input sizes needed. The input is public, so
// nothing here needs to run in constant time.
void hash160(PublicKeyView key, std::span<std::uint8_t, HASH160_SIZE> out) noexcept;

// HASH160 of a P2WPKH script, the hash in a P2SH-P2WPKH scriptPubKey.
void hash160(P2wpkhScriptView script, std::span<std::uint8_t, HASH160_SIZE> out) noexcept;

}  // namespace sp
