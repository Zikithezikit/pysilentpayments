#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include <doctest/doctest.h>

#include "core/context.hpp"
#include "core/labels.hpp"
#include "core/limits.hpp"
#include "core/receiver.hpp"
#include "core/status.hpp"

#include "support.hpp"

namespace {

using OutputKey = std::array<std::uint8_t, sp::XONLY_PUBKEY_SIZE>;
using Tweak = std::array<std::uint8_t, sp::TWEAK_SIZE>;
using Label = std::array<std::uint8_t, sp::LABEL_SIZE>;
using test::Bytes;
using test::Outpoint;

// Data of the BIP-352 vector file. Every receiving case has this recipient.
constexpr std::string_view SCAN_KEY =
    "0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c";
constexpr std::string_view SPEND_PUBKEY =
    "025cc9856d6f8375350e123978daac200c260cb5b5ae83106cab90484dcd8fcf36";

// "Simple send: two inputs": the txid of the smallest outpoint, the public
// keys of the two P2PKH inputs, the output and its tweak.
constexpr std::string_view TXID =
    "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16";
constexpr std::string_view INPUT_PUBKEY_A =
    "025a1e61f898173040e20616d43e9f496fba90338a39faa1ed98fcbaeee4dd9be5";
constexpr std::string_view INPUT_PUBKEY_B =
    "03bd85685d03d111699b15d046319febe77f8de5286e9e512703cdee1bf3be3792";
constexpr std::string_view SIMPLE_OUTPUT =
    "3e9fce73d4e77a4809908e3c3a2e54ee147b9312dc5044a193d1fc85de46e3c1";
constexpr std::string_view SIMPLE_TWEAK =
    "f438b40179a3c4262de12986c0e6cce0634007cdc79c1dcd3e20b9ebc2e7eef6";

// The cases with labels have the same smallest outpoint and another second
// input.
constexpr std::string_view INPUT_PUBKEY_C =
    "03782eeb913431ca6e9b8c2fd80a5f72ed2024ef72a3c6fb10263c379937323338";

// "Receiving with labels: label with odd parity": labels 2, 3 and 1001337,
// and one output, paid to label 3.
constexpr std::uint32_t ODD_PARITY_LABEL = 3;
constexpr std::string_view ODD_PARITY_OUTPUT =
    "67626aebb3c4307cf0f6c39ca23247598fabf675ab783292eb2f81ae75ad1f8c";
constexpr std::string_view ODD_PARITY_TWEAK =
    "6024ae214876356b8d917716e7707d267ae16a0fdb07de2a786b74a7bbcddead";

// "Multiple outputs with labels: un-labeled and labeled address; same
// recipient": label 1, the outputs in the order of the transaction.
constexpr std::uint32_t CHANGE_LABEL = 1;
constexpr std::string_view LABELED_OUTPUT =
    "39f42624d5c32a77fda80ff0acee269afec601d3791803e80252ae04e4ffcf4c";
constexpr std::string_view LABELED_TWEAK =
    "43100f89f1a6bf10081c92b473ffc57ceac7dbed600b6aba9bb3976f17dbb914";
constexpr std::string_view UNLABELED_OUTPUT =
    "f207162b1a7abc51c42017bef055e9ec1efc3d3567cb720357e2b84325db33ac";
constexpr std::string_view UNLABELED_TWEAK =
    "33ce085c3c11eaad13694aae3c20301a6c83382ec89a7cde96c6799e2f88805a";

// The order n of the secp256k1 group (SEC 2, section 2.4.1).
constexpr std::string_view GROUP_ORDER =
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
// Above the field size p, so not the x coordinate of a point.
constexpr std::uint8_t NOT_A_COORDINATE = 0xFF;

Bytes items(std::initializer_list<std::string_view> hex_items) {
    Bytes bytes;
    for (const std::string_view item : hex_items) {
        REQUIRE(item.size() % 2 == 0);
        for (std::size_t i = 0; i < item.size(); i += 2) {
            const auto byte = test::from_hex<1>(item.substr(i, 2));
            bytes.push_back(byte.front());
        }
    }
    return bytes;
}

std::pair<Label, Tweak> label_and_tweak(std::uint32_t m) {
    REQUIRE(sp::context_init() == sp::Status::Ok);
    const auto scan_key = test::from_hex<sp::SECRET_KEY_SIZE>(SCAN_KEY);
    Label label{};
    Tweak tweak{};
    REQUIRE(sp::create_label(scan_key, m, label, tweak) == sp::Status::Ok);
    return {label, tweak};
}

struct LabelTable {
    Bytes labels;
    Bytes tweaks;
};

// The table of labels m, in ascending byte order as scan_outputs wants it.
LabelTable label_table(std::initializer_list<std::uint32_t> numbers) {
    std::vector<std::pair<Label, Tweak>> entries;
    for (const std::uint32_t m : numbers) {
        entries.push_back(label_and_tweak(m));
    }
    std::ranges::sort(entries);
    LabelTable table;
    for (const auto& [label, tweak] : entries) {
        table.labels.insert(table.labels.end(), label.begin(), label.end());
        table.tweaks.insert(table.tweaks.end(), tweak.begin(), tweak.end());
    }
    return table;
}

struct Transaction {
    Bytes input_pubkeys;
    Bytes outputs;
    LabelTable labels;
    Outpoint smallest = test::outpoint(TXID);
    test::SecretKey scan_key = test::from_hex<sp::SECRET_KEY_SIZE>(SCAN_KEY);
    test::PublicKey spend_pubkey = test::from_hex<sp::COMPRESSED_PUBKEY_SIZE>(SPEND_PUBKEY);

    [[nodiscard]] sp::ScanInputs inputs() const {
        return {.smallest_outpoint = smallest,
                .input_pubkeys = input_pubkeys,
                .outputs = outputs,
                .scan_key = scan_key,
                .spend_pubkey = spend_pubkey,
                .labels = labels.labels,
                .label_tweaks = labels.tweaks};
    }
};

Transaction simple() {
    return {.input_pubkeys = items({INPUT_PUBKEY_A, INPUT_PUBKEY_B}),
            .outputs = items({SIMPLE_OUTPUT}),
            .labels = {}};
}

Transaction with_change() {
    return {.input_pubkeys = items({INPUT_PUBKEY_A, INPUT_PUBKEY_C}),
            .outputs = items({LABELED_OUTPUT, UNLABELED_OUTPUT}),
            .labels = label_table({CHANGE_LABEL})};
}

struct Result {
    sp::Status status = sp::Status::Internal;
    std::size_t count = 0;
    Bytes found;
    bool scratch_is_zero = false;

    [[nodiscard]] std::span<const std::uint8_t> item(std::size_t index) const {
        return std::span(found).subspan(index * sp::FOUND_OUTPUT_SIZE, sp::FOUND_OUTPUT_SIZE);
    }
    [[nodiscard]] bool output_is(std::size_t index, std::string_view hex) const {
        return std::ranges::equal(item(index).first<sp::XONLY_PUBKEY_SIZE>(),
                                  test::from_hex<sp::XONLY_PUBKEY_SIZE>(hex));
    }
    [[nodiscard]] bool tweak_is(std::size_t index, std::string_view hex) const {
        return std::ranges::equal(item(index).subspan(sp::XONLY_PUBKEY_SIZE, sp::TWEAK_SIZE),
                                  test::from_hex<sp::TWEAK_SIZE>(hex));
    }
    [[nodiscard]] std::span<const std::uint8_t> label(std::size_t index) const {
        return item(index).last<sp::LABEL_SIZE>();
    }
};

// Calls scan_outputs with found outputs and scratch of the right sizes, both
// filled with a marker first.
Result scan(const Transaction& transaction) {
    REQUIRE(sp::context_init() == sp::Status::Ok);
    constexpr std::uint8_t MARKER = 0xA5;
    const std::size_t outputs = transaction.outputs.size() / sp::XONLY_PUBKEY_SIZE;
    const std::size_t input_pubkeys = transaction.input_pubkeys.size() / sp::COMPRESSED_PUBKEY_SIZE;
    Bytes scratch(sp::scan_scratch_size(input_pubkeys, outputs), MARKER);
    Result result;
    result.found.assign(sp::max_found_outputs(outputs) * sp::FOUND_OUTPUT_SIZE, MARKER);
    result.status = sp::scan_outputs(transaction.inputs(), result.found, result.count, scratch);
    result.scratch_is_zero = test::all_zero(scratch);
    return result;
}

// A failed scan leaves nothing behind.
void check_refused(const Transaction& transaction, sp::Status expected) {
    const Result result = scan(transaction);
    CHECK(result.status == expected);
    CHECK(result.count == 0);
    CHECK(test::all_zero(result.found));
    CHECK(result.scratch_is_zero);
}

}  // namespace

TEST_CASE("scan_outputs finds the outputs of the BIP-352 vectors") {
    SUBCASE("an output without a label") {
        const Result result = scan(simple());
        REQUIRE(result.status == sp::Status::Ok);
        REQUIRE(result.count == 1);
        CHECK(result.output_is(0, SIMPLE_OUTPUT));
        CHECK(result.tweak_is(0, SIMPLE_TWEAK));
        CHECK(test::all_zero(result.label(0)));
        CHECK(result.scratch_is_zero);
    }
    SUBCASE("an output paid to a label with an odd Y, among three labels") {
        Transaction transaction = with_change();
        transaction.outputs = items({ODD_PARITY_OUTPUT});
        transaction.labels = label_table({2, ODD_PARITY_LABEL, 1001337});
        const Result result = scan(transaction);
        REQUIRE(result.status == sp::Status::Ok);
        REQUIRE(result.count == 1);
        CHECK(result.output_is(0, ODD_PARITY_OUTPUT));
        CHECK(result.tweak_is(0, ODD_PARITY_TWEAK));
        CHECK(std::ranges::equal(result.label(0), label_and_tweak(ODD_PARITY_LABEL).first));
    }
    SUBCASE("an output to the address and one to its change label, in the order of k") {
        const Result result = scan(with_change());
        REQUIRE(result.status == sp::Status::Ok);
        REQUIRE(result.count == 2);
        CHECK(result.output_is(0, UNLABELED_OUTPUT));
        CHECK(result.tweak_is(0, UNLABELED_TWEAK));
        CHECK(test::all_zero(result.label(0)));
        CHECK(result.output_is(1, LABELED_OUTPUT));
        CHECK(result.tweak_is(1, LABELED_TWEAK));
        CHECK(std::ranges::equal(result.label(1), label_and_tweak(CHANGE_LABEL).first));
        CHECK(result.scratch_is_zero);
    }
}

TEST_CASE("scan_outputs finds nothing in a transaction that does not pay the recipient") {
    const auto finds_nothing = [](const Transaction& transaction) {
        const Result result = scan(transaction);
        CHECK(result.status == sp::Status::Ok);
        CHECK(result.count == 0);
        CHECK(result.scratch_is_zero);
    };
    Transaction transaction = simple();

    SUBCASE("no input public keys") {
        transaction.input_pubkeys.clear();
        finds_nothing(transaction);
    }
    SUBCASE("no outputs") {
        transaction.outputs.clear();
        finds_nothing(transaction);
    }
    SUBCASE("input public keys that sum to the point at infinity") {
        const test::PublicKey point = test::valid_point(1);
        const test::PublicKey negation = test::negated(point);
        transaction.input_pubkeys.assign(point.begin(), point.end());
        transaction.input_pubkeys.insert(transaction.input_pubkeys.end(), negation.begin(),
                                         negation.end());
        finds_nothing(transaction);
    }
    SUBCASE("another smallest outpoint") {
        transaction.smallest.back() ^= 0x01;
        finds_nothing(transaction);
    }
    SUBCASE("an output paid to a label the table does not have") {
        Transaction change = with_change();
        change.labels = label_table({2});
        const Result result = scan(change);
        REQUIRE(result.status == sp::Status::Ok);
        REQUIRE(result.count == 1);
        CHECK(result.output_is(0, UNLABELED_OUTPUT));
    }
}

TEST_CASE("scan_outputs skips output keys that are not points") {
    Transaction transaction = simple();
    const Bytes not_a_point(sp::XONLY_PUBKEY_SIZE, NOT_A_COORDINATE);
    transaction.outputs = test::concat(not_a_point, transaction.outputs);
    const Result result = scan(transaction);
    REQUIRE(result.status == sp::Status::Ok);
    REQUIRE(result.count == 1);
    CHECK(result.output_is(0, SIMPLE_OUTPUT));
    CHECK(result.tweak_is(0, SIMPLE_TWEAK));

    transaction.outputs = not_a_point;
    const Result only_bad = scan(transaction);
    CHECK(only_bad.status == sp::Status::Ok);
    CHECK(only_bad.count == 0);
}

TEST_CASE("scan_outputs refuses keys that are out of range or not points") {
    const Bytes order = items({GROUP_ORDER});
    for (const Bytes& bad :
         {Bytes(sp::SECRET_KEY_SIZE, 0x00), order, Bytes(sp::SECRET_KEY_SIZE, 0xFF)}) {
        Transaction transaction = simple();
        std::ranges::copy(bad, transaction.scan_key.begin());
        check_refused(transaction, sp::Status::InvalidSecretKey);
    }

    Transaction bad_spend = simple();
    bad_spend.spend_pubkey.front() = 0x04;
    check_refused(bad_spend, sp::Status::InvalidPublicKey);

    Transaction bad_input = simple();
    bad_input.input_pubkeys.at(sp::COMPRESSED_PUBKEY_SIZE) = 0x04;
    check_refused(bad_input, sp::Status::InvalidPublicKey);
}

TEST_CASE("scan_outputs checks the label table") {
    SUBCASE("a tweak that is zero or not below the group order") {
        const Bytes order = items({GROUP_ORDER});
        for (const Bytes& bad : {Bytes(sp::TWEAK_SIZE, 0x00), order}) {
            Transaction transaction = with_change();
            std::ranges::copy(bad, transaction.labels.tweaks.begin());
            check_refused(transaction, sp::Status::InvalidLabelTweak);
        }
    }
    SUBCASE("labels out of order, or repeated") {
        Transaction transaction = with_change();
        transaction.labels = label_table({2, 3});
        std::ranges::swap_ranges(std::span(transaction.labels.labels).first(sp::LABEL_SIZE),
                                 std::span(transaction.labels.labels).last(sp::LABEL_SIZE));
        check_refused(transaction, sp::Status::LabelsNotAscending);

        transaction.labels = label_table({CHANGE_LABEL, CHANGE_LABEL});
        check_refused(transaction, sp::Status::LabelsNotAscending);
    }
    SUBCASE("a label that is not a point is allowed, and matches nothing") {
        Transaction transaction = with_change();
        const LabelTable change = transaction.labels;
        transaction.labels.labels = test::concat(Bytes(sp::LABEL_SIZE, 0x00), change.labels);
        transaction.labels.tweaks = test::concat(change.tweaks, change.tweaks);
        const Result result = scan(transaction);
        REQUIRE(result.status == sp::Status::Ok);
        CHECK(result.count == 2);
    }
}

TEST_CASE("scan_outputs checks the sizes of its arguments") {
    REQUIRE(sp::context_init() == sp::Status::Ok);
    const Transaction valid = with_change();
    Bytes found(2 * sp::FOUND_OUTPUT_SIZE);
    Bytes scratch(sp::scan_scratch_size(sp::MAX_INPUTS, sp::MAX_TAPROOT_OUTPUTS));
    const auto status = [&](const Transaction& transaction, std::span<std::uint8_t> out,
                            std::span<std::uint8_t> memory) {
        std::size_t count = 0;
        return sp::scan_outputs(transaction.inputs(), out, count, memory);
    };
    const auto status_of = [&](const Transaction& transaction) {
        return status(transaction, found, scratch);
    };
    CHECK(status_of(valid) == sp::Status::Ok);

    SUBCASE("each list is a whole number of items") {
        Transaction transaction = valid;
        transaction.input_pubkeys.pop_back();
        CHECK(status_of(transaction) == sp::Status::InvalidLength);
        transaction = valid;
        transaction.outputs.pop_back();
        CHECK(status_of(transaction) == sp::Status::InvalidLength);
        transaction = valid;
        transaction.labels.labels.pop_back();
        CHECK(status_of(transaction) == sp::Status::InvalidLength);
        transaction = valid;
        transaction.labels.tweaks.pop_back();
        CHECK(status_of(transaction) == sp::Status::InvalidLength);
        transaction.labels.tweaks = test::repeat(valid.labels.tweaks, 2);
        CHECK(status_of(transaction) == sp::Status::InvalidLength);
    }
    SUBCASE("the counts are within the limits") {
        Transaction transaction = valid;
        transaction.input_pubkeys = test::repeat(items({INPUT_PUBKEY_A}), sp::MAX_INPUTS + 1);
        CHECK(status_of(transaction) == sp::Status::InvalidLength);
        transaction = valid;
        transaction.outputs = test::repeat(items({UNLABELED_OUTPUT}), sp::MAX_TAPROOT_OUTPUTS + 1);
        Bytes many_found(sp::K_MAX * sp::FOUND_OUTPUT_SIZE);
        CHECK(status(transaction, many_found, scratch) == sp::Status::InvalidLength);
        transaction = valid;
        transaction.labels.labels = test::repeat(valid.labels.labels, sp::MAX_LABELS + 1);
        transaction.labels.tweaks = test::repeat(valid.labels.tweaks, sp::MAX_LABELS + 1);
        CHECK(status_of(transaction) == sp::Status::InvalidLength);
    }
    SUBCASE("the found outputs have room for max_found_outputs items, and no more") {
        Bytes three(3 * sp::FOUND_OUTPUT_SIZE);
        CHECK(status(valid, three, scratch) == sp::Status::InvalidLength);
        CHECK(status(valid, std::span(found).first(sp::FOUND_OUTPUT_SIZE), scratch) ==
              sp::Status::InvalidLength);
    }
    SUBCASE("the scratch must have the size scan_scratch_size gives") {
        const std::size_t needed = sp::scan_scratch_size(2, 2);
        const std::span<std::uint8_t> memory(scratch);
        CHECK(status(valid, found, memory.first(needed)) == sp::Status::Ok);
        CHECK(status(valid, found, memory.first(needed / 2)) == sp::Status::InvalidLength);
        CHECK(status(valid, found, {}) == sp::Status::InvalidLength);
        // An odd address: the arrays in the scratch are aligned inside it.
        CHECK(status(valid, found, memory.subspan(1, needed)) == sp::Status::Ok);
    }
}

TEST_CASE("scan_scratch_size is zero above the limits") {
    CHECK(sp::scan_scratch_size(1, 1) > 0);
    CHECK(sp::scan_scratch_size(sp::MAX_INPUTS, sp::MAX_TAPROOT_OUTPUTS) > 0);
    CHECK(sp::scan_scratch_size(sp::MAX_INPUTS + 1, 1) == 0);
    CHECK(sp::scan_scratch_size(1, sp::MAX_TAPROOT_OUTPUTS + 1) == 0);
    CHECK(sp::scan_scratch_size(1, 2) < sp::scan_scratch_size(2, 2));
    CHECK(sp::scan_scratch_size(2, 1) < sp::scan_scratch_size(2, 2));
}

TEST_CASE("a scan finds at most one output per k, up to K_max") {
    CHECK(sp::max_found_outputs(0) == 0);
    CHECK(sp::max_found_outputs(1) == 1);
    CHECK(sp::max_found_outputs(sp::K_MAX) == sp::K_MAX);
    CHECK(sp::max_found_outputs(sp::MAX_TAPROOT_OUTPUTS) == sp::K_MAX);
}
