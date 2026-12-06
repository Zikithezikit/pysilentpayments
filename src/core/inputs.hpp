#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "core/limits.hpp"
#include "core/status.hpp"

namespace sp {

// One transaction input, as far as key extraction reads it. Of the witness
// stack only the number of items and the last two items matter.
struct InputView {
    std::span<const std::uint8_t> script_sig;
    // The scriptPubKey of the output this input spends.
    std::span<const std::uint8_t> script_pubkey;
    std::size_t witness_items = 0;
    std::span<const std::uint8_t> witness_last;
    std::span<const std::uint8_t> witness_second_last;
};

struct InputKey {
    // False if the input does not count toward the shared secret.
    bool found = false;
    // The compressed public key. For a taproot input it is the output key
    // with the prefix of an even Y coordinate.
    std::array<std::uint8_t, COMPRESSED_PUBKEY_SIZE> key{};
};

// BIP-352, "Inputs For Shared Secret Derivation": the public key of a P2TR,
// P2WPKH, P2SH-P2WPKH or P2PKH input. An input of another kind, or one whose
// key is not a compressed point on the curve, is not an error: `out.found`
// stays false.
[[nodiscard]] Status extract_input_key(const InputView& input, InputKey& out) noexcept;

// BIP-352, "Scanning silent payment eligible transactions": a transaction that
// spends an output with a SegWit version above 1 is not eligible. True if
// `script_pubkey` is such an output.
[[nodiscard]] bool spends_future_segwit(std::span<const std::uint8_t> script_pubkey) noexcept;

}  // namespace sp
