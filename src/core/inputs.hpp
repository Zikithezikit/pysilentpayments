#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "core/keys.hpp"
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

// How the secret key of an eligible input counts when a sender creates outputs
// (BIP-352, "Creating outputs"): the key of a P2TR input is negated if its
// public key has an odd Y coordinate, the others are taken as they are.
enum class InputKeyKind : std::uint8_t { Taproot, Plain };

// For a sender: whether `secret_key` signs for `script_pubkey`, the script of
// the output an input spends, and how it counts. A P2TR output key must be the
// x-only public key of the secret key. P2PKH and P2WPKH hold the HASH160 of
// the compressed public key, P2SH the HASH160 of the P2WPKH script of that
// hash. Anything else is SecretKeyMismatch: a key that does not match, an
// uncompressed key, and every other kind of script. `kind` is set when the
// status is Ok.
[[nodiscard]] Status match_secret_key(std::span<const std::uint8_t> script_pubkey,
                                      SecretKeyView secret_key, InputKeyKind& kind) noexcept;

// BIP-352, "Scanning silent payment eligible transactions": a transaction that
// spends an output with a SegWit version above 1 is not eligible. True if
// `script_pubkey` is such an output.
[[nodiscard]] bool spends_future_segwit(std::span<const std::uint8_t> script_pubkey) noexcept;

}  // namespace sp
