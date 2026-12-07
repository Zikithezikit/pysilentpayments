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

// The secret and public keys of the two P2PKH inputs in the first case of the
// BIP-352 test vectors.
TEST_CASE("create_public_key matches the BIP-352 vectors") {
    struct Case {
        const char* secret_key;
        const char* public_key;
    };
    const std::array<Case, 2> cases = {{
        {"eadc78165ff1f8ea94ad7cfdc54990738a4c53f6e0507b42154201b8e5dff3b1",
         "025a1e61f898173040e20616d43e9f496fba90338a39faa1ed98fcbaeee4dd9be5"},
        {"93f5ed907ad5b2bdbbdcb5d9116ebc0a4e1f92f910d5260237fa45a9408aad16",
         "03bd85685d03d111699b15d046319febe77f8de5286e9e512703cdee1bf3be3792"},
    }};
    for (const Case& entry : cases) {
        test::PublicKey pubkey{};
        const auto key = test::from_hex<sp::SECRET_KEY_SIZE>(entry.secret_key);
        REQUIRE(sp::create_public_key(key, pubkey) == sp::Status::Ok);
        CHECK(pubkey == test::from_hex<sp::COMPRESSED_PUBKEY_SIZE>(entry.public_key));
    }
}

TEST_CASE("create_public_key refuses keys out of range") {
    test::PublicKey pubkey{};
    CHECK(sp::create_public_key(test::secret_key(0x00), pubkey) == sp::Status::InvalidSecretKey);
    // Above the group order.
    CHECK(sp::create_public_key(test::secret_key(0xff), pubkey) == sp::Status::InvalidSecretKey);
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
