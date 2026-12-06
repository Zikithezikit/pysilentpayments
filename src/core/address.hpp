#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

namespace sp {

inline constexpr std::string_view HRP_MAINNET = "sp";
inline constexpr std::string_view HRP_TESTNET = "tsp";

// Length of a version 0 address with the longer prefix: prefix, separator,
// version, 106 payload characters and the checksum.
inline constexpr std::size_t V0_ADDRESS_MAX_LENGTH = 117;

struct DecodedAddress {
    // Points at HRP_MAINNET or HRP_TESTNET.
    std::string_view hrp;
    std::uint8_t version = 0;
    std::array<std::uint8_t, COMPRESSED_PUBKEY_SIZE> scan_pubkey{};
    std::array<std::uint8_t, COMPRESSED_PUBKEY_SIZE> spend_pubkey{};
};

// Writes the version 0 address for the two keys into `out` and its length
// into `length`. `spend_pubkey` is B_m: the spend key, labeled or not.
[[nodiscard]] Status encode_address(std::string_view hrp, PublicKeyView scan_pubkey,
                                    PublicKeyView spend_pubkey, std::span<char> out,
                                    std::size_t& length) noexcept;

// BIP-352, "Versions": version 0 must carry exactly the two keys, versions 1
// to 30 may carry more after them, and version 31 is refused.
[[nodiscard]] Status decode_address(std::span<const char> address, DecodedAddress& out) noexcept;

}  // namespace sp
