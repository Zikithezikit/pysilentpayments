#include <cstdint>
#include <string_view>

#include <doctest/doctest.h>

#include "core/bech32m.hpp"

namespace bech32m = sp::bech32m;

TEST_CASE("every symbol maps to a character and back") {
    for (std::uint8_t symbol = 0; symbol < bech32m::SYMBOL_COUNT; ++symbol) {
        CHECK(bech32m::symbol_from_char(bech32m::char_from_symbol(symbol)) == symbol);
    }
    CHECK(bech32m::char_from_symbol(0) == 'q');
    CHECK(bech32m::char_from_symbol(31) == 'l');
}

TEST_CASE("characters outside the set are not symbols") {
    // BIP-173 leaves out 1, b, i and o; upper case is handled by the caller.
    for (const char character : std::string_view("1bio Q!~")) {
        CHECK(bech32m::symbol_from_char(character) == bech32m::SYMBOL_COUNT);
    }
}

TEST_CASE("the checksum of a string with six zero symbols appended closes it") {
    const std::string_view hrp = "tsp";
    std::uint32_t state = bech32m::polymod_start(hrp);
    for (int i = 0; i < 6; ++i) {
        state = bech32m::polymod_step(state, 0);
    }
    const std::uint32_t checksum = state ^ bech32m::CHECKSUM_CONSTANT;

    std::uint32_t verify = bech32m::polymod_start(hrp);
    for (int i = 0; i < 6; ++i) {
        const auto symbol = static_cast<std::uint8_t>((checksum >> (5 * (5 - i))) & 31U);
        verify = bech32m::polymod_step(verify, symbol);
    }
    CHECK(verify == bech32m::CHECKSUM_CONSTANT);
    CHECK(bech32m::polymod_start("sp") != bech32m::polymod_start("tsp"));
}
