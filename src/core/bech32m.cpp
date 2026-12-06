#include "core/bech32m.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace sp::bech32m {

namespace {

constexpr std::string_view CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static_assert(CHARSET.size() == SYMBOL_COUNT);

// BIP-173, "Checksum": the generator of the BCH code, one word per bit of the
// top symbol.
constexpr std::array<std::uint32_t, SYMBOL_BITS> GENERATOR = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa,
                                                              0x3d4233dd, 0x2a1462b3};
// The checksum is CHECKSUM_SIZE symbols, and the state holds exactly that.
constexpr std::size_t STATE_BITS = CHECKSUM_SIZE * SYMBOL_BITS;
static_assert(STATE_BITS < 32);
static_assert((CHECKSUM_CONSTANT >> STATE_BITS) == 0);
constexpr std::size_t TOP_SHIFT = STATE_BITS - SYMBOL_BITS;
constexpr std::uint32_t LOW_MASK = (1U << TOP_SHIFT) - 1;

}  // namespace

std::uint32_t polymod_step(std::uint32_t state, std::uint8_t symbol) noexcept {
    const std::uint32_t top = state >> TOP_SHIFT;
    std::uint32_t next = ((state & LOW_MASK) << SYMBOL_BITS) ^ symbol;
    for (std::size_t bit = 0; bit < GENERATOR.size(); ++bit) {
        if (((top >> bit) & 1U) != 0) {
            next ^= GENERATOR[bit];
        }
    }
    return next;
}

std::uint32_t polymod_start(std::string_view hrp) noexcept {
    std::uint32_t state = 1;
    for (const char character : hrp) {
        const auto code = static_cast<std::uint8_t>(character);
        state = polymod_step(state, static_cast<std::uint8_t>(code >> SYMBOL_BITS));
    }
    state = polymod_step(state, 0);
    for (const char character : hrp) {
        const auto code = static_cast<std::uint8_t>(character);
        state = polymod_step(state, static_cast<std::uint8_t>(code & SYMBOL_MASK));
    }
    return state;
}

std::uint8_t symbol_from_char(char character) noexcept {
    const std::size_t symbol = CHARSET.find(character);
    if (symbol == std::string_view::npos) {
        return SYMBOL_COUNT;
    }
    return static_cast<std::uint8_t>(symbol);
}

char char_from_symbol(std::uint8_t symbol) noexcept {
    return CHARSET[symbol & SYMBOL_MASK];
}

}  // namespace sp::bech32m
