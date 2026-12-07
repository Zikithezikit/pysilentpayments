#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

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

// The bytes of a hex string of exactly 2 * N digits.
template <std::size_t N>
std::array<std::uint8_t, N> from_hex(std::string_view hex) {
    constexpr std::string_view DIGITS = "0123456789abcdef";
    REQUIRE(hex.size() == 2 * N);
    std::array<std::uint8_t, N> bytes{};
    for (std::size_t i = 0; i < N; ++i) {
        const std::size_t high = DIGITS.find(hex.at(2 * i));
        const std::size_t low = DIGITS.find(hex.at((2 * i) + 1));
        REQUIRE(high != std::string_view::npos);
        REQUIRE(low != std::string_view::npos);
        bytes.at(i) = static_cast<std::uint8_t>((high << 4U) | low);
    }
    return bytes;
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

using Bytes = std::vector<std::uint8_t>;
using Outpoint = std::array<std::uint8_t, sp::OUTPOINT_SIZE>;

inline constexpr std::size_t TXID_SIZE = 32;

// An outpoint with output index 0, from a txid as it is displayed: a
// transaction stores the txid in the reverse byte order.
inline Outpoint outpoint(std::string_view txid) {
    const auto displayed = from_hex<TXID_SIZE>(txid);
    Outpoint serialized{};
    std::ranges::reverse_copy(displayed, serialized.begin());
    return serialized;
}

// Appends the N bytes of a hex string.
template <std::size_t N>
void append(Bytes& bytes, std::string_view hex) {
    const auto item = from_hex<N>(hex);
    bytes.insert(bytes.end(), item.begin(), item.end());
}

inline Bytes repeat(const Bytes& item, std::size_t count) {
    Bytes bytes;
    for (std::size_t i = 0; i < count; ++i) {
        bytes.insert(bytes.end(), item.begin(), item.end());
    }
    return bytes;
}

inline Bytes concat(const Bytes& left, const Bytes& right) {
    Bytes bytes = left;
    bytes.insert(bytes.end(), right.begin(), right.end());
    return bytes;
}

inline bool all_zero(std::span<const std::uint8_t> bytes) {
    return std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0; });
}

}  // namespace test
