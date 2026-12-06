#include <algorithm>
#include <array>
#include <cstdint>

#include <doctest/doctest.h>

#include "core/keys.hpp"
#include "core/labels.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

#include "support.hpp"

namespace {

using Tweak = std::array<std::uint8_t, sp::TWEAK_SIZE>;

template <typename Bytes>
bool all_zero(const Bytes& bytes) {
    return std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0; });
}

}  // namespace

TEST_CASE("check_public_key accepts points and nothing else") {
    const test::PublicKey point = test::valid_point(1);
    CHECK(sp::check_public_key(point) == sp::Status::Ok);
    CHECK(sp::check_public_key(test::negated(point)) == sp::Status::Ok);

    test::PublicKey bad_prefix = point;
    bad_prefix.front() = 0x04;
    CHECK(sp::check_public_key(bad_prefix) == sp::Status::InvalidPublicKey);
    CHECK(sp::check_public_key(test::PublicKey{}) == sp::Status::InvalidPublicKey);
}

TEST_CASE("create_label is deterministic and depends on m") {
    test::PublicKey first{};
    test::PublicKey again{};
    test::PublicKey other{};
    Tweak first_tweak{};
    Tweak again_tweak{};
    Tweak other_tweak{};
    const test::SecretKey key = test::secret_key(0x22);
    REQUIRE(sp::create_label(key, 7, first, first_tweak) == sp::Status::Ok);
    REQUIRE(sp::create_label(key, 7, again, again_tweak) == sp::Status::Ok);
    REQUIRE(sp::create_label(key, 8, other, other_tweak) == sp::Status::Ok);
    CHECK(first == again);
    CHECK(first_tweak == again_tweak);
    CHECK(first != other);
    CHECK(first_tweak != other_tweak);
    CHECK(sp::check_public_key(first) == sp::Status::Ok);
}

TEST_CASE("create_label refuses an invalid scan key and clears its outputs") {
    for (const std::uint8_t fill : {std::uint8_t{0x00}, std::uint8_t{0xFF}}) {
        test::PublicKey label{};
        Tweak tweak{};
        label.fill(0xAA);
        tweak.fill(0xAA);
        CHECK(sp::create_label(test::secret_key(fill), 0, label, tweak) ==
              sp::Status::InvalidSecretKey);
        CHECK(all_zero(label));
        CHECK(all_zero(tweak));
    }
}

TEST_CASE("create_labeled_spend_pubkey adds the label") {
    const test::PublicKey spend = test::valid_point(1);
    const test::PublicKey label = test::valid_point(2);
    test::PublicKey labeled{};
    test::PublicKey swapped{};
    REQUIRE(sp::create_labeled_spend_pubkey(spend, label, labeled) == sp::Status::Ok);
    REQUIRE(sp::create_labeled_spend_pubkey(label, spend, swapped) == sp::Status::Ok);
    CHECK(labeled == swapped);
    CHECK(labeled != spend);
    CHECK(sp::check_public_key(labeled) == sp::Status::Ok);
}

TEST_CASE("create_labeled_spend_pubkey refuses bad input") {
    const test::PublicKey spend = test::valid_point(1);
    const test::PublicKey label = test::valid_point(2);
    test::PublicKey labeled{};
    CHECK(sp::create_labeled_spend_pubkey(test::PublicKey{}, label, labeled) ==
          sp::Status::InvalidPublicKey);
    CHECK(sp::create_labeled_spend_pubkey(spend, test::PublicKey{}, labeled) ==
          sp::Status::InvalidLabel);
    CHECK(sp::create_labeled_spend_pubkey(spend, test::negated(spend), labeled) ==
          sp::Status::PointAtInfinity);
}
