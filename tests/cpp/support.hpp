#pragma once

#include <array>
#include <cstdint>

#include <doctest/doctest.h>

#include "core/context.hpp"
#include "core/labels.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

namespace test {

using PublicKey = std::array<std::uint8_t, sp::COMPRESSED_PUBKEY_SIZE>;
using SecretKey = std::array<std::uint8_t, sp::SECRET_KEY_SIZE>;

inline SecretKey secret_key(std::uint8_t fill) {
    SecretKey key{};
    key.fill(fill);
    return key;
}

// A valid point, made by the library: the label number `m` of a fixed scan key.
inline PublicKey valid_point(std::uint32_t m) {
    REQUIRE(sp::context_init() == sp::Status::Ok);
    PublicKey point{};
    std::array<std::uint8_t, sp::TWEAK_SIZE> tweak{};
    REQUIRE(sp::create_label(secret_key(0x11), m, point, tweak) == sp::Status::Ok);
    return point;
}

// The same x coordinate with the other y: the negation of the point.
inline PublicKey negated(PublicKey point) {
    point.front() ^= 0x01;
    return point;
}

}  // namespace test
