#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>

#include "core/context.hpp"
#include "core/limits.hpp"
#include "core/sender.hpp"
#include "core/status.hpp"

#include "support.hpp"

namespace {

using OutputKey = std::array<std::uint8_t, sp::XONLY_PUBKEY_SIZE>;
using test::Bytes;
using test::Outpoint;

// Data of the BIP-352 vector file: the inputs, the recipient and the output
// of "Simple send: two inputs", both inputs P2PKH.
constexpr std::string_view TXID_A =
    "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16";
constexpr std::string_view KEY_A =
    "eadc78165ff1f8ea94ad7cfdc54990738a4c53f6e0507b42154201b8e5dff3b1";
constexpr std::string_view KEY_B =
    "93f5ed907ad5b2bdbbdcb5d9116ebc0a4e1f92f910d5260237fa45a9408aad16";
constexpr std::string_view SCAN =
    "0220bcfac5b99e04ad1a06ddfb016ee13582609d60b6291e98d01a9bc9a16c96d4";
constexpr std::string_view SPEND =
    "025cc9856d6f8375350e123978daac200c260cb5b5ae83106cab90484dcd8fcf36";
constexpr std::string_view SIMPLE_OUTPUT =
    "3e9fce73d4e77a4809908e3c3a2e54ee147b9312dc5044a193d1fc85de46e3c1";

// "Single recipient: taproot input with odd y-value and non-taproot input":
// the same outpoints and recipient, a taproot key and a P2PKH key.
constexpr std::string_view TAPROOT_KEY =
    "1d37787c2b7116ee983e9f9c13269df29091b391c04db94239e0d2bc2182c3bf";
constexpr std::string_view KEY_WITH_TAPROOT =
    "8d4751f6e8a3586880fb66c19ae277969bd5aa06f61c4ee2f1e2486efdf666d3";
constexpr std::string_view TAPROOT_OUTPUT =
    "359358f59ee9e9eec3f00bdf4882570fd5c182e451aa2650b788544aff012a3a";

// "Multiple outputs: multiple outputs, multiple recipients": KEY_A and this
// key, one output for the recipient above and two for a second one.
constexpr std::string_view KEY_C =
    "0378e95685b74565fa56751b84a32dfd18545d10d691641b8372e32164fad66a";
constexpr std::string_view SCAN_2 =
    "02062d49ffc02787d586c608dfbec184aa91a6597d97b463ea5c6babd9d17a95a3";
constexpr std::string_view SPEND_2 =
    "0381eb9a9a9ec739d527c1631b31b421566f5c2a47b4ab5b1f6a686dfb68eab716";
constexpr std::array<std::string_view, 3> MULTIPLE_OUTPUTS = {
    "2e847bb01d1b491da512ddd760b8509617ee38057003d6115d00ba562451323a",
    "841792c33c9dc6193e76744134125d40add8f2f4a96475f28ba150be032d64e8",
    "f207162b1a7abc51c42017bef055e9ec1efc3d3567cb720357e2b84325db33ac",
};

// "Input keys sum up to zero / point at infinity": two P2WPKH keys.
constexpr std::string_view ZERO_SUM_KEY_1 =
    "a6df6a0bb448992a301df4258e06a89fe7cf7146f59ac3bd5ff26083acb22ceb";
constexpr std::string_view ZERO_SUM_KEY_2 =
    "592095f44bb766d5cfe20bda71f9575ed2df6b9fb9addc7e5fdffe0923841456";

// The order n of the secp256k1 group (SEC 2, section 2.4.1).
constexpr std::string_view GROUP_ORDER =
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

Bytes keys(std::initializer_list<std::string_view> hex_keys) {
    Bytes bytes;
    for (const std::string_view key : hex_keys) {
        test::append<sp::SECRET_KEY_SIZE>(bytes, key);
    }
    return bytes;
}

Bytes recipient(std::string_view scan = SCAN, std::string_view spend = SPEND) {
    Bytes bytes;
    test::append<sp::COMPRESSED_PUBKEY_SIZE>(bytes, scan);
    test::append<sp::COMPRESSED_PUBKEY_SIZE>(bytes, spend);
    return bytes;
}

struct Result {
    sp::Status status = sp::Status::Internal;
    Bytes outputs;
    bool scratch_is_zero = false;

    [[nodiscard]] OutputKey output(std::size_t index) const {
        OutputKey key{};
        std::copy_n(outputs.begin() + static_cast<std::ptrdiff_t>(index * key.size()), key.size(),
                    key.begin());
        return key;
    }
};

// Calls create_outputs with outputs and scratch of the right sizes, both
// filled with a marker first.
Result send(const Bytes& taproot_keys, const Bytes& plain_keys, const Bytes& recipients) {
    REQUIRE(sp::context_init() == sp::Status::Ok);
    constexpr std::uint8_t MARKER = 0xA5;
    const Outpoint smallest = test::outpoint(TXID_A);
    const std::size_t input_keys = (taproot_keys.size() + plain_keys.size()) / sp::SECRET_KEY_SIZE;
    const std::size_t recipient_count = recipients.size() / sp::RECIPIENT_SIZE;
    Bytes scratch(sp::sender_scratch_size(input_keys, recipient_count), MARKER);
    Result result;
    result.outputs.assign(recipient_count * sp::XONLY_PUBKEY_SIZE, MARKER);
    const sp::SenderInputs inputs{.smallest_outpoint = smallest,
                                  .taproot_keys = taproot_keys,
                                  .plain_keys = plain_keys,
                                  .recipients = recipients};
    result.status = sp::create_outputs(inputs, result.outputs, scratch);
    result.scratch_is_zero = test::all_zero(scratch);
    return result;
}

}  // namespace

TEST_CASE("create_outputs reproduces outputs of the BIP-352 vectors") {
    SUBCASE("two keys that are not taproot keys") {
        const Result result = send({}, keys({KEY_A, KEY_B}), recipient());
        REQUIRE(result.status == sp::Status::Ok);
        CHECK(result.output(0) == test::from_hex<sp::XONLY_PUBKEY_SIZE>(SIMPLE_OUTPUT));
        CHECK(result.scratch_is_zero);
    }
    SUBCASE("a taproot key with an odd Y and another key") {
        const Result result = send(keys({TAPROOT_KEY}), keys({KEY_WITH_TAPROOT}), recipient());
        REQUIRE(result.status == sp::Status::Ok);
        CHECK(result.output(0) == test::from_hex<sp::XONLY_PUBKEY_SIZE>(TAPROOT_OUTPUT));
        CHECK(result.scratch_is_zero);
    }
    SUBCASE("three outputs for two scan keys") {
        const Bytes recipients =
            test::concat(recipient(), test::repeat(recipient(SCAN_2, SPEND_2), 2));
        const Result result = send({}, keys({KEY_A, KEY_C}), recipients);
        REQUIRE(result.status == sp::Status::Ok);
        std::array<OutputKey, MULTIPLE_OUTPUTS.size()> outputs{};
        std::array<OutputKey, MULTIPLE_OUTPUTS.size()> expected{};
        for (std::size_t i = 0; i < outputs.size(); ++i) {
            outputs.at(i) = result.output(i);
            expected.at(i) = test::from_hex<sp::XONLY_PUBKEY_SIZE>(MULTIPLE_OUTPUTS.at(i));
        }
        // The vector lists the outputs as a set.
        std::ranges::sort(outputs);
        std::ranges::sort(expected);
        CHECK(outputs == expected);
    }
}

TEST_CASE("create_outputs: an output belongs to the recipient at the same position") {
    const Bytes first = recipient();
    const Bytes second = recipient(SCAN_2, SPEND_2);
    const Bytes plain_keys = keys({KEY_A, KEY_B});
    const Result forward = send({}, plain_keys, test::concat(first, second));
    const Result backward = send({}, plain_keys, test::concat(second, first));
    REQUIRE(forward.status == sp::Status::Ok);
    REQUIRE(backward.status == sp::Status::Ok);
    CHECK(forward.output(0) == test::from_hex<sp::XONLY_PUBKEY_SIZE>(SIMPLE_OUTPUT));
    CHECK(forward.output(0) == backward.output(1));
    CHECK(forward.output(1) == backward.output(0));
    CHECK(forward.output(0) != forward.output(1));
}

TEST_CASE("create_outputs: the smallest outpoint is part of the result") {
    REQUIRE(sp::context_init() == sp::Status::Ok);
    const Bytes plain_keys = keys({KEY_A, KEY_B});
    const Bytes recipients = recipient();
    Outpoint other = test::outpoint(TXID_A);
    other.back() ^= 0x01;
    const sp::SenderInputs inputs{.smallest_outpoint = other,
                                  .taproot_keys = {},
                                  .plain_keys = plain_keys,
                                  .recipients = recipients};
    OutputKey output{};
    Bytes scratch(sp::sender_scratch_size(2, 1));
    REQUIRE(sp::create_outputs(inputs, output, scratch) == sp::Status::Ok);
    CHECK(output != test::from_hex<sp::XONLY_PUBKEY_SIZE>(SIMPLE_OUTPUT));
}

TEST_CASE("create_outputs needs a secret key") {
    const Result result = send({}, {}, recipient());
    CHECK(result.status == sp::Status::NoInputKeys);
    CHECK(test::all_zero(result.outputs));
    CHECK(result.scratch_is_zero);
}

TEST_CASE("create_outputs fails when the keys sum to zero") {
    const Result result = send({}, keys({ZERO_SUM_KEY_1, ZERO_SUM_KEY_2}), recipient());
    CHECK(result.status == sp::Status::OutputCreationFailed);
    CHECK(test::all_zero(result.outputs));
    CHECK(result.scratch_is_zero);

    // As taproot keys both count with the sign of an even Y, so they add up.
    CHECK(send(keys({ZERO_SUM_KEY_1, ZERO_SUM_KEY_2}), {}, recipient()).status == sp::Status::Ok);
}

TEST_CASE("create_outputs refuses secret keys that are out of range") {
    const Bytes zero(sp::SECRET_KEY_SIZE, 0x00);
    const Bytes order = keys({GROUP_ORDER});
    const Bytes largest(sp::SECRET_KEY_SIZE, 0xFF);
    const Bytes good = keys({KEY_A});
    for (const Bytes& bad : {zero, order, largest}) {
        const Result as_plain = send(keys({TAPROOT_KEY}), test::concat(good, bad), recipient());
        CHECK(as_plain.status == sp::Status::InvalidSecretKey);
        CHECK(test::all_zero(as_plain.outputs));
        CHECK(as_plain.scratch_is_zero);

        const Result as_taproot = send(test::concat(good, bad), good, recipient());
        CHECK(as_taproot.status == sp::Status::InvalidSecretKey);
        CHECK(test::all_zero(as_taproot.outputs));
        // The keypair of the good key was in the scratch by then.
        CHECK(as_taproot.scratch_is_zero);
    }
}

TEST_CASE("create_outputs refuses recipient keys that are not points") {
    const Bytes plain_keys = keys({KEY_A, KEY_B});
    Bytes bad_scan = recipient();
    bad_scan.front() = 0x04;
    Bytes bad_spend = recipient();
    bad_spend.at(sp::COMPRESSED_PUBKEY_SIZE) = 0x04;
    const Bytes zeros(sp::RECIPIENT_SIZE, 0x00);
    for (const Bytes& bad : {bad_scan, bad_spend, zeros}) {
        const Result result = send({}, plain_keys, test::concat(recipient(), bad));
        CHECK(result.status == sp::Status::InvalidPublicKey);
        CHECK(test::all_zero(result.outputs));
    }
}

TEST_CASE("create_outputs: a group has at most K_max recipients") {
    const Bytes plain_keys = keys({KEY_A, KEY_B});
    const Bytes in_group = recipient();
    // The same scan key with another spend key, as a labeled address has.
    const Bytes labeled = recipient(SCAN, SPEND_2);
    const Bytes other_group = recipient(SCAN_2, SPEND_2);

    SUBCASE("K_max recipients pass") {
        const Result result = send({}, plain_keys, test::repeat(in_group, sp::K_MAX));
        REQUIRE(result.status == sp::Status::Ok);
        CHECK(result.output(0) == test::from_hex<sp::XONLY_PUBKEY_SIZE>(SIMPLE_OUTPUT));
        CHECK(result.output(sp::K_MAX - 1) != result.output(0));
    }
    SUBCASE("one more fails") {
        const Result result = send({}, plain_keys, test::repeat(in_group, sp::K_MAX + 1));
        CHECK(result.status == sp::Status::RecipientGroupTooLarge);
        CHECK(test::all_zero(result.outputs));
        CHECK(result.scratch_is_zero);
    }
    SUBCASE("the group is counted wherever its recipients are") {
        const Bytes scattered =
            test::concat(test::concat(labeled, test::repeat(in_group, sp::K_MAX - 1)),
                         test::concat(other_group, in_group));
        CHECK(send({}, plain_keys, scattered).status == sp::Status::RecipientGroupTooLarge);
    }
    SUBCASE("K_max recipients and one of another group pass, in the order given") {
        const Bytes recipients = test::concat(test::concat(in_group, other_group),
                                              test::repeat(in_group, sp::K_MAX - 1));
        const Result result = send({}, plain_keys, recipients);
        REQUIRE(result.status == sp::Status::Ok);
        const Result alone = send({}, plain_keys, other_group);
        REQUIRE(alone.status == sp::Status::Ok);
        CHECK(result.output(0) == test::from_hex<sp::XONLY_PUBKEY_SIZE>(SIMPLE_OUTPUT));
        CHECK(result.output(1) == alone.output(0));
    }
}

TEST_CASE("create_outputs checks the sizes of its arguments") {
    REQUIRE(sp::context_init() == sp::Status::Ok);
    const Outpoint smallest = test::outpoint(TXID_A);
    const Bytes plain_keys = keys({KEY_A, KEY_B});
    const Bytes recipients = recipient();
    const Bytes short_key(sp::SECRET_KEY_SIZE - 1, 0x01);
    const Bytes short_recipient(sp::RECIPIENT_SIZE - 1, 0x02);
    const Bytes too_many_keys((sp::MAX_INPUTS + 1) * sp::SECRET_KEY_SIZE, 0x01);
    const Bytes half_the_keys(((sp::MAX_INPUTS / 2) + 1) * sp::SECRET_KEY_SIZE, 0x01);
    const Bytes too_many_recipients = test::repeat(recipients, sp::MAX_RECIPIENTS + 1);
    OutputKey output{};
    Bytes many_outputs((sp::MAX_RECIPIENTS + 1) * sp::XONLY_PUBKEY_SIZE);
    Bytes scratch(sp::sender_scratch_size(sp::MAX_INPUTS, sp::MAX_RECIPIENTS));

    const auto status = [&](const Bytes& taproot, const Bytes& plain, const Bytes& to,
                            std::span<std::uint8_t> out, std::span<std::uint8_t> memory) {
        const sp::SenderInputs inputs{.smallest_outpoint = smallest,
                                      .taproot_keys = taproot,
                                      .plain_keys = plain,
                                      .recipients = to};
        return sp::create_outputs(inputs, out, memory);
    };

    CHECK(status({}, plain_keys, recipients, output, scratch) == sp::Status::Ok);
    CHECK(status(short_key, plain_keys, recipients, output, scratch) == sp::Status::InvalidLength);
    CHECK(status({}, short_key, recipients, output, scratch) == sp::Status::InvalidLength);
    CHECK(status({}, plain_keys, short_recipient, output, scratch) == sp::Status::InvalidLength);
    CHECK(status({}, plain_keys, {}, {}, scratch) == sp::Status::InvalidLength);
    CHECK(status(too_many_keys, {}, recipients, output, scratch) == sp::Status::InvalidLength);
    CHECK(status({}, too_many_keys, recipients, output, scratch) == sp::Status::InvalidLength);
    CHECK(status(half_the_keys, half_the_keys, recipients, output, scratch) ==
          sp::Status::InvalidLength);
    CHECK(status({}, plain_keys, too_many_recipients, many_outputs, scratch) ==
          sp::Status::InvalidLength);

    SUBCASE("the outputs must have room for one key per recipient, and no more") {
        Bytes two_outputs(2 * sp::XONLY_PUBKEY_SIZE);
        CHECK(status({}, plain_keys, recipients, two_outputs, scratch) ==
              sp::Status::InvalidLength);
        CHECK(status({}, plain_keys, recipients, std::span(output).first(1), scratch) ==
              sp::Status::InvalidLength);
    }
    SUBCASE("the scratch must have the size sender_scratch_size gives") {
        const std::size_t needed = sp::sender_scratch_size(2, 1);
        const std::span<std::uint8_t> memory(scratch);
        CHECK(status({}, plain_keys, recipients, output, memory.first(needed)) == sp::Status::Ok);
        CHECK(status(plain_keys, {}, recipients, output, memory.first(needed)) == sp::Status::Ok);
        // The size allows for a keypair per key, so half of it is too little
        // when the keys are taproot keys.
        CHECK(status(plain_keys, {}, recipients, output, memory.first(needed / 2)) ==
              sp::Status::InvalidLength);
        CHECK(status({}, plain_keys, recipients, output, {}) == sp::Status::InvalidLength);
        // An odd address: the arrays in the scratch are aligned inside it.
        CHECK(status(plain_keys, {}, recipients, output, memory.subspan(1, needed)) ==
              sp::Status::Ok);
    }
}

TEST_CASE("create_outputs either fits in a scratch or refuses it, at every size") {
    // The arrays are carved from the scratch one after another, so the sizes
    // below the one sender_scratch_size gives run out of room at each of them
    // in turn. A fresh buffer of each size lets a sanitizer see a write past it.
    REQUIRE(sp::context_init() == sp::Status::Ok);
    const Outpoint smallest = test::outpoint(TXID_A);
    const Bytes taproot_keys = keys({TAPROOT_KEY});
    const Bytes plain_keys = keys({KEY_WITH_TAPROOT});
    const Bytes recipients = recipient();
    const sp::SenderInputs inputs{.smallest_outpoint = smallest,
                                  .taproot_keys = taproot_keys,
                                  .plain_keys = plain_keys,
                                  .recipients = recipients};
    const std::size_t needed = sp::sender_scratch_size(2, 1);
    bool fitted = false;
    for (std::size_t size = 0; size <= needed; ++size) {
        Bytes scratch(size);
        OutputKey output{};
        const sp::Status status = sp::create_outputs(inputs, output, scratch);
        if (status == sp::Status::Ok) {
            fitted = true;
            CHECK(output == test::from_hex<sp::XONLY_PUBKEY_SIZE>(TAPROOT_OUTPUT));
        } else {
            // Once a size fits, every larger one does.
            CHECK(!fitted);
            CHECK(status == sp::Status::InvalidLength);
        }
    }
    CHECK(fitted);
}

TEST_CASE("sender_scratch_size is zero above the limits") {
    CHECK(sp::sender_scratch_size(1, 1) > 0);
    CHECK(sp::sender_scratch_size(sp::MAX_INPUTS, sp::MAX_RECIPIENTS) > 0);
    CHECK(sp::sender_scratch_size(sp::MAX_INPUTS + 1, 1) == 0);
    CHECK(sp::sender_scratch_size(1, sp::MAX_RECIPIENTS + 1) == 0);
    CHECK(sp::sender_scratch_size(2, 1) < sp::sender_scratch_size(2, 2));
    CHECK(sp::sender_scratch_size(1, 2) < sp::sender_scratch_size(2, 2));
}

TEST_CASE("the limits of a transaction follow from the block weight") {
    // 4,000,000 weight units, four per byte, 41 bytes per input and 43 per
    // taproot output.
    CHECK(sp::MAX_INPUTS == 24390);
    CHECK(sp::MAX_RECIPIENTS == 23255);
}
