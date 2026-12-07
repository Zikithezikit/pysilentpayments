#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "core/limits.hpp"
#include "core/status.hpp"

namespace sp {

// A recipient as an address carries it: B_scan, then B_m, both compressed.
inline constexpr std::size_t RECIPIENT_SIZE = 2 * COMPRESSED_PUBKEY_SIZE;

// What a sender knows. The three lists are items of a fixed size, back to
// back.
struct SenderInputs {
    // The smallest outpoint, in byte order, over every input of the
    // transaction, eligible or not.
    std::span<const std::uint8_t, OUTPOINT_SIZE> smallest_outpoint;
    // The secret keys of the eligible taproot inputs, SECRET_KEY_SIZE each. A
    // key is the secret of the output key, with the taproot tweak applied.
    std::span<const std::uint8_t> taproot_keys;
    // The secret keys of the other eligible inputs, SECRET_KEY_SIZE each.
    std::span<const std::uint8_t> plain_keys;
    // RECIPIENT_SIZE each.
    std::span<const std::uint8_t> recipients;
};

// The working memory create_outputs needs for this many input keys and
// recipients, in bytes. Zero if a count is above its limit.
[[nodiscard]] std::size_t sender_scratch_size(std::size_t input_keys,
                                              std::size_t recipients) noexcept;

// BIP-352, "Creating outputs": one x-only output key per recipient, in the
// order of the recipients, XONLY_PUBKEY_SIZE each. Recipients with the same
// scan key form a group, and the k of an output is its position in its group.
//
// `scratch` holds secret keys during the call and is wiped before it returns.
// On failure `outputs` is zero.
[[nodiscard]] Status create_outputs(const SenderInputs& inputs, std::span<std::uint8_t> outputs,
                                    std::span<std::uint8_t> scratch) noexcept;

}  // namespace sp
