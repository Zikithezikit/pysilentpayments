#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>

#include <doctest/doctest.h>

#include "core/secure.hpp"

namespace {

using Secret = sp::SecretBytes<32>;

bool all_zero(std::span<const std::uint8_t> bytes) {
    return std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0; });
}

void fill(Secret& secret) {
    std::ranges::fill(secret.bytes(), std::uint8_t{0xA5});
}

}  // namespace

TEST_CASE("secure_wipe zeroes the buffer") {
    std::array<std::uint8_t, 64> buffer{};
    buffer.fill(0xFF);
    sp::secure_wipe(buffer);
    CHECK(all_zero(buffer));

    sp::secure_wipe({});
}

TEST_CASE("SecretBytes starts zeroed and wipes on request") {
    Secret secret;
    CHECK(all_zero(secret.bytes()));
    fill(secret);
    CHECK_FALSE(all_zero(secret.bytes()));
    secret.wipe();
    CHECK(all_zero(secret.bytes()));
}

TEST_CASE("SecretBytes wipes the source of a move") {
    Secret source;
    fill(source);

    Secret constructed(std::move(source));
    CHECK(all_zero(source.bytes()));  // NOLINT(bugprone-use-after-move)
    CHECK(constructed.bytes()[0] == 0xA5);

    Secret assigned;
    assigned = std::move(constructed);
    CHECK(all_zero(constructed.bytes()));  // NOLINT(bugprone-use-after-move)
    CHECK(assigned.bytes()[31] == 0xA5);

    Secret& self = assigned;
    assigned = std::move(self);
    CHECK(assigned.bytes()[0] == 0xA5);
}

TEST_CASE("SecretBytes wipes its storage when destroyed") {
    alignas(Secret) std::array<std::byte, sizeof(Secret)> storage{};
    Secret* secret = std::construct_at(reinterpret_cast<Secret*>(storage.data()));
    fill(*secret);
    std::destroy_at(secret);
    CHECK(std::ranges::all_of(storage, [](std::byte byte) { return byte == std::byte{0}; }));
}
