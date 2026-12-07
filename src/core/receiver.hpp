#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

namespace sp {

// One found output as scan_outputs writes it: the x-only output key, the
// tweak to add to the spend key, and the label the output was found with.
// The label is all zeros, which no point encodes as, if there was none.
inline constexpr std::size_t FOUND_OUTPUT_SIZE = XONLY_PUBKEY_SIZE + TWEAK_SIZE + LABEL_SIZE;

// What a recipient knows about a transaction and about itself. The lists are
// items of a fixed size, back to back.
struct ScanInputs {
    // The smallest outpoint, in byte order, over every input of the
    // transaction, eligible or not.
    std::span<const std::uint8_t, OUTPOINT_SIZE> smallest_outpoint;
    // The public keys of the eligible inputs, COMPRESSED_PUBKEY_SIZE each, as
    // extract_input_key gives them.
    std::span<const std::uint8_t> input_pubkeys;
    // The keys of the taproot outputs, XONLY_PUBKEY_SIZE each, in the order
    // of the transaction.
    std::span<const std::uint8_t> outputs;
    SecretKeyView scan_key;
    // B_spend, without a label.
    PublicKeyView spend_pubkey;
    // The labels to look for, LABEL_SIZE each, in ascending byte order and
    // without repetition, and the tweak of each, TWEAK_SIZE each, in the
    // same order.
    std::span<const std::uint8_t> labels;
    std::span<const std::uint8_t> label_tweaks;
};

// A scan finds at most one output per k, and BIP-352 stops at k = K_max.
[[nodiscard]] constexpr std::size_t max_found_outputs(std::size_t outputs) noexcept {
    return std::min(outputs, K_MAX);
}

// The working memory scan_outputs needs for this many input public keys and
// outputs, in bytes. Zero if a count is above its limit.
[[nodiscard]] std::size_t scan_scratch_size(std::size_t input_pubkeys,
                                            std::size_t outputs) noexcept;

// BIP-352, "Scanning": finds the outputs of a transaction that belong to the
// recipient. Writes `found_count` items of FOUND_OUTPUT_SIZE to `found`,
// which must have room for max_found_outputs() of them, in the order of k.
//
// An output key that is not the x coordinate of a point is skipped. A
// transaction without input public keys, or whose keys sum to the point at
// infinity, is not a silent payment: nothing is found and the status is Ok.
//
// `scratch` holds tweaks during the call and is wiped before it returns. On
// failure `found` is zero.
[[nodiscard]] Status scan_outputs(const ScanInputs& inputs, std::span<std::uint8_t> found,
                                  std::size_t& found_count,
                                  std::span<std::uint8_t> scratch) noexcept;

}  // namespace sp
