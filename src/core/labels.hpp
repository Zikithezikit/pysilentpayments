#pragma once

#include <cstdint>
#include <span>

#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

namespace sp {

using LabelView = std::span<const std::uint8_t, LABEL_SIZE>;

// BIP-352, "Address encoding": label_tweak = hash_BIP0352/Label(b_scan || m)
// and label = label_tweak * G. On failure both outputs are zero.
[[nodiscard]] Status create_label(SecretKeyView scan_key, std::uint32_t m,
                                  std::span<std::uint8_t, LABEL_SIZE> label,
                                  std::span<std::uint8_t, TWEAK_SIZE> label_tweak) noexcept;

// B_m = B_spend + label.
[[nodiscard]] Status create_labeled_spend_pubkey(
    PublicKeyView spend_pubkey, LabelView label,
    std::span<std::uint8_t, COMPRESSED_PUBKEY_SIZE> labeled_spend_pubkey) noexcept;

}  // namespace sp
