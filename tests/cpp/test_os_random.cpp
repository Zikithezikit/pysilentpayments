#include <array>
#include <cstdint>

#include <doctest/doctest.h>

#include "core/os_random.hpp"

TEST_CASE("os_random fills the buffer") {
    std::array<std::uint8_t, 32> first{};
    std::array<std::uint8_t, 32> second{};
    REQUIRE(sp::os_random(first) == sp::Status::Ok);
    REQUIRE(sp::os_random(second) == sp::Status::Ok);
    CHECK(first != second);
    CHECK(first != std::array<std::uint8_t, 32>{});
}

TEST_CASE("os_random rejects sizes it cannot serve") {
    std::array<std::uint8_t, sp::OS_RANDOM_MAX + 1> too_large{};
    CHECK(sp::os_random(too_large) == sp::Status::InvalidLength);
    CHECK(sp::os_random({}) == sp::Status::InvalidLength);

    std::array<std::uint8_t, sp::OS_RANDOM_MAX> largest{};
    CHECK(sp::os_random(largest) == sp::Status::Ok);
}
