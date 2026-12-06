// The core before context_init(): every function that needs the library's
// context fails with Status::Internal instead of handing libsecp256k1 a null
// context. This file is its own test program, because a context, once made,
// lasts until the process ends.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include <doctest/doctest.h>

#include "core/hash160.hpp"
#include "core/inputs.hpp"
#include "core/keys.hpp"
#include "core/labels.hpp"
#include "core/light_client.hpp"
#include "core/limits.hpp"
#include "core/receiver.hpp"
#include "core/sender.hpp"
#include "core/status.hpp"

#include "support.hpp"

namespace {

using test::Bytes;
using test::PublicKey;

// The public key of the first input of the BIP-352 vector "Simple send: two
// inputs".
constexpr std::string_view INPUT_PUBKEY =
    "025a1e61f898173040e20616d43e9f496fba90338a39faa1ed98fcbaeee4dd9be5";

}  // namespace

TEST_CASE("functions that need the context fail before it exists") {
    const PublicKey pubkey = test::from_hex<sp::COMPRESSED_PUBKEY_SIZE>(INPUT_PUBKEY);
    const test::SecretKey key = test::secret_key(0x11);
    const test::Outpoint outpoint{};

    PublicKey out{};
    CHECK(sp::check_public_key(pubkey) == sp::Status::Internal);
    CHECK(sp::create_public_key(key, out) == sp::Status::Internal);

    std::array<std::uint8_t, sp::LABEL_SIZE> label{};
    std::array<std::uint8_t, sp::TWEAK_SIZE> tweak{};
    CHECK(sp::create_label(key, 1, label, tweak) == sp::Status::Internal);
    CHECK(sp::create_labeled_spend_pubkey(pubkey, pubkey, out) == sp::Status::Internal);

    Bytes recipient =
        test::concat(Bytes(pubkey.begin(), pubkey.end()), Bytes(pubkey.begin(), pubkey.end()));
    Bytes outputs(sp::XONLY_PUBKEY_SIZE);
    Bytes scratch(sp::sender_scratch_size(1, 1));
    const sp::SenderInputs sender{.smallest_outpoint = outpoint,
                                  .taproot_keys = {},
                                  .plain_keys = key,
                                  .recipients = recipient};
    CHECK(sp::create_outputs(sender, outputs, scratch) == sp::Status::Internal);

    const std::array<std::uint8_t, sp::XONLY_PUBKEY_SIZE> output_key{};
    Bytes found(sp::FOUND_OUTPUT_SIZE);
    std::size_t count = 1;
    const sp::ScanInputs scan{.smallest_outpoint = outpoint,
                              .input_pubkeys = pubkey,
                              .outputs = output_key,
                              .scan_key = key,
                              .spend_pubkey = pubkey,
                              .labels = {},
                              .label_tweaks = {}};
    CHECK(sp::scan_outputs(scan, found, count, scratch) == sp::Status::Internal);
    CHECK(count == 0);

    std::array<std::uint8_t, sp::TWEAK_DATA_SIZE> tweak_data{};
    bool has_tweak_data = true;
    CHECK(sp::create_tweak_data(outpoint, pubkey, tweak_data, has_tweak_data, scratch) ==
          sp::Status::Internal);
    CHECK(!has_tweak_data);

    Bytes candidates(sp::XONLY_PUBKEY_SIZE);
    CHECK(sp::create_candidate_outputs(key, pubkey, pubkey, 0, tweak, candidates) ==
          sp::Status::Internal);
}

TEST_CASE("key extraction fails before the context exists") {
    // A P2PKH input: its key needs a check on the curve, and so the context.
    const PublicKey pubkey = test::from_hex<sp::COMPRESSED_PUBKEY_SIZE>(INPUT_PUBKEY);
    std::array<std::uint8_t, sp::HASH160_SIZE> hash{};
    sp::hash160(pubkey, hash);
    const Bytes script_pubkey = test::concat(
        test::concat(Bytes{0x76, 0xa9, sp::HASH160_SIZE}, Bytes(hash.begin(), hash.end())),
        Bytes{0x88, 0xac});
    const Bytes script_sig =
        test::concat(Bytes{sp::COMPRESSED_PUBKEY_SIZE}, Bytes(pubkey.begin(), pubkey.end()));
    sp::InputKey input_key;
    sp::InputView input;
    input.script_sig = script_sig;
    input.script_pubkey = script_pubkey;
    CHECK(sp::extract_input_key(input, input_key) == sp::Status::Internal);
    CHECK(!input_key.found);
}
