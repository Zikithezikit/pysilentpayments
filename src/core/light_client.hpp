#pragma once

// Helpers for light clients, which get 33 bytes of tweak data per transaction
// from an index server instead of the transaction itself (BIP-352, "Appendix
// A: Light Client Support"). libsecp256k1 v0.8.0 has no functions for this,
// so these are built on its public ones; bitcoin-core/secp256k1#1912 would
// add them to the library.

#include <cstddef>
#include <cstdint>
#include <span>

#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

namespace sp {

// input_hash * A, a compressed point.
inline constexpr std::size_t TWEAK_DATA_SIZE = COMPRESSED_PUBKEY_SIZE;
// A light client looks for its address and for each of its labels: the spend
// public key and one labeled spend public key per label.
inline constexpr std::size_t MAX_SPEND_PUBKEYS = MAX_LABELS + 1;

using TweakDataView = std::span<const std::uint8_t, TWEAK_DATA_SIZE>;

// The working memory create_tweak_data needs for this many input public keys,
// in bytes. Zero above MAX_INPUTS.
[[nodiscard]] std::size_t tweak_data_scratch_size(std::size_t input_pubkeys) noexcept;

// BIP-352, "Tweak Data": input_hash * A of a transaction, what an index server
// serves to light clients. The arguments are those of scan_outputs.
//
// A transaction without input public keys, or whose keys sum to the point at
// infinity, is not a silent payment: `found` is false and the status is Ok.
// `scratch` is wiped before the function returns.
[[nodiscard]] Status create_tweak_data(
    std::span<const std::uint8_t, OUTPOINT_SIZE> smallest_outpoint,
    std::span<const std::uint8_t> input_pubkeys,
    std::span<std::uint8_t, TWEAK_DATA_SIZE> tweak_data, bool& found,
    std::span<std::uint8_t> scratch) noexcept;

// BIP-352, "Scanning", for one k, from tweak data: t_k, and for each spend
// public key B, COMPRESSED_PUBKEY_SIZE each, the x-only output key
// B + t_k * G that would pay it. `candidates` has room for one
// XONLY_PUBKEY_SIZE key per spend public key. k is below K_MAX, since a
// recipient does not look further.
//
// The scan key is multiplied with secp256k1_ecdh, in constant time. t_k is as
// secret as the scan key. On failure `t_k` and `candidates` are zero.
[[nodiscard]] Status create_candidate_outputs(SecretKeyView scan_key, TweakDataView tweak_data,
                                              std::span<const std::uint8_t> spend_pubkeys,
                                              std::uint32_t k,
                                              std::span<std::uint8_t, TWEAK_SIZE> t_k,
                                              std::span<std::uint8_t> candidates) noexcept;

}  // namespace sp
