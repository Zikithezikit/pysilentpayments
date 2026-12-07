#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

// The checksum and character set of Bech32m (BIP-350). Addresses are public,
// so nothing here needs to run in constant time.
namespace sp::bech32m {

inline constexpr std::size_t CHECKSUM_SIZE = 6;
// The polymod of a valid Bech32m string. Bech32 (BIP-173) uses 1.
inline constexpr std::uint32_t CHECKSUM_CONSTANT = 0x2bc830a3;
inline constexpr std::size_t SYMBOL_BITS = 5;
inline constexpr std::uint8_t SYMBOL_COUNT = 1U << SYMBOL_BITS;
inline constexpr std::uint8_t SYMBOL_MASK = SYMBOL_COUNT - 1;
inline constexpr char SEPARATOR = '1';

// The checksum state after the human-readable part, which must be lower case.
[[nodiscard]] std::uint32_t polymod_start(std::string_view hrp) noexcept;

// The checksum state after one more data symbol.
[[nodiscard]] std::uint32_t polymod_step(std::uint32_t state, std::uint8_t symbol) noexcept;

// The value of a lower-case data character, or SYMBOL_COUNT if it is not one.
[[nodiscard]] std::uint8_t symbol_from_char(char character) noexcept;

// The character for a symbol; only the low five bits are used.
[[nodiscard]] char char_from_symbol(std::uint8_t symbol) noexcept;

}  // namespace sp::bech32m
