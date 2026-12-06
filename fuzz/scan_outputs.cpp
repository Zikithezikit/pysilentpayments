// Scanning. The first byte picks one of two runs:
//
// - a round trip: the fuzzer chooses how many outputs a sender pays to one
//   recipient, which of them go to a label, and the outputs of others that
//   sit between them. The scan must find each payment, in the order of k,
//   with its label, and the light-client helpers must give the same output
//   key for each k.
// - raw input: every argument comes from the fuzzer. The scan may fail only
//   with a status that names a bad argument, and reports only outputs and
//   labels it was given.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "core/labels.hpp"
#include "core/light_client.hpp"
#include "core/limits.hpp"
#include "core/receiver.hpp"
#include "core/sender.hpp"
#include "core/status.hpp"

#include "harness.hpp"

namespace {

using Bytes = std::vector<std::uint8_t>;
using Label = std::array<std::uint8_t, sp::LABEL_SIZE>;
using Tweak = std::array<std::uint8_t, sp::TWEAK_SIZE>;

constexpr std::size_t MAX_PAYMENTS = 8;
constexpr std::size_t MAX_OTHER_OUTPUTS = 4;
constexpr std::size_t MAX_RAW_ITEMS = 8;
constexpr std::uint8_t MARKER = 0xA5;

// The BIP-352 vector "Simple send: two inputs": the secret and public keys of
// its two inputs, its smallest outpoint in the byte order of a transaction,
// and the recipient's keys.
constexpr std::string_view INPUT_KEYS =
    "eadc78165ff1f8ea94ad7cfdc54990738a4c53f6e0507b42154201b8e5dff3b1"
    "93f5ed907ad5b2bdbbdcb5d9116ebc0a4e1f92f910d5260237fa45a9408aad16";
constexpr std::string_view INPUT_PUBKEYS =
    "025a1e61f898173040e20616d43e9f496fba90338a39faa1ed98fcbaeee4dd9be5"
    "03bd85685d03d111699b15d046319febe77f8de5286e9e512703cdee1bf3be3792";
constexpr std::string_view SMALLEST_OUTPOINT =
    "169e1e83e930853391bc6f35f605c6754cfead57cf8387639d3b4096c54f18f400000000";
constexpr std::string_view SCAN_KEY =
    "0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c";
constexpr std::string_view SCAN_PUBKEY =
    "0220bcfac5b99e04ad1a06ddfb016ee13582609d60b6291e98d01a9bc9a16c96d4";
constexpr std::string_view SPEND_PUBKEY =
    "025cc9856d6f8375350e123978daac200c260cb5b5ae83106cab90484dcd8fcf36";

Bytes from_hex(std::string_view hex) {
    constexpr std::string_view DIGITS = "0123456789abcdef";
    fuzz::require(hex.size() % 2 == 0);
    Bytes bytes(hex.size() / 2);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const std::size_t high = DIGITS.find(hex.at(2 * i));
        const std::size_t low = DIGITS.find(hex.at((2 * i) + 1));
        fuzz::require(high != std::string_view::npos && low != std::string_view::npos);
        bytes.at(i) = static_cast<std::uint8_t>((high << 4U) | low);
    }
    return bytes;
}

void append(Bytes& bytes, std::span<const std::uint8_t> item) {
    bytes.insert(bytes.end(), item.begin(), item.end());
}

bool all_zero(std::span<const std::uint8_t> bytes) {
    return std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0; });
}

// `count` items of `size` bytes from the input; zeros where it runs out.
Bytes take_items(fuzz::Input& input, std::size_t count, std::size_t size) {
    Bytes items(count * size);
    std::ranges::copy(input.bytes(items.size()), items.begin());
    return items;
}

struct Arguments {
    Bytes smallest_outpoint = from_hex(SMALLEST_OUTPOINT);
    Bytes input_pubkeys = from_hex(INPUT_PUBKEYS);
    Bytes outputs;
    Bytes scan_key = from_hex(SCAN_KEY);
    Bytes spend_pubkey = from_hex(SPEND_PUBKEY);
    Bytes labels;
    Bytes label_tweaks;
};

struct Scan {
    sp::Status status = sp::Status::Internal;
    std::size_t count = 0;
    Bytes found;

    [[nodiscard]] std::span<const std::uint8_t> item(std::size_t k) const {
        return std::span(found).subspan(k * sp::FOUND_OUTPUT_SIZE, sp::FOUND_OUTPUT_SIZE);
    }
};

// Runs scan_outputs and checks what holds for every scan: the scratch is
// wiped, and a failure leaves no found output behind.
Scan run_scan(const Arguments& arguments) {
    const sp::ScanInputs inputs{
        .smallest_outpoint = std::span(arguments.smallest_outpoint).first<sp::OUTPOINT_SIZE>(),
        .input_pubkeys = arguments.input_pubkeys,
        .outputs = arguments.outputs,
        .scan_key = std::span(arguments.scan_key).first<sp::SECRET_KEY_SIZE>(),
        .spend_pubkey = std::span(arguments.spend_pubkey).first<sp::COMPRESSED_PUBKEY_SIZE>(),
        .labels = arguments.labels,
        .label_tweaks = arguments.label_tweaks};
    const std::size_t outputs = arguments.outputs.size() / sp::XONLY_PUBKEY_SIZE;
    Bytes scratch(
        sp::scan_scratch_size(arguments.input_pubkeys.size() / sp::COMPRESSED_PUBKEY_SIZE, outputs),
        MARKER);
    Scan scan;
    scan.found.assign(sp::max_found_outputs(outputs) * sp::FOUND_OUTPUT_SIZE, MARKER);
    scan.status = sp::scan_outputs(inputs, scan.found, scan.count, scratch);
    fuzz::require(all_zero(scratch));
    fuzz::require(scan.count <= sp::max_found_outputs(outputs));
    if (scan.status != sp::Status::Ok) {
        fuzz::require(scan.count == 0 && all_zero(scan.found));
    }
    return scan;
}

struct Payment {
    Bytes recipient;
    Label label{};  // all zeros for none
};

// A payment to the recipient's address, or to its label m.
Payment pay_to(fuzz::Input& input, std::vector<std::pair<Label, Tweak>>& labels) {
    Payment payment{.recipient = from_hex(SCAN_PUBKEY)};
    const Bytes spend_pubkey = from_hex(SPEND_PUBKEY);
    if (input.byte() % 2 == 0) {
        append(payment.recipient, spend_pubkey);
        return payment;
    }
    const std::uint32_t m = input.byte();
    Tweak tweak{};
    const Bytes scan_key = from_hex(SCAN_KEY);
    fuzz::require(sp::create_label(std::span(scan_key).first<sp::SECRET_KEY_SIZE>(), m,
                                   payment.label, tweak) == sp::Status::Ok);
    std::array<std::uint8_t, sp::COMPRESSED_PUBKEY_SIZE> labeled{};
    fuzz::require(
        sp::create_labeled_spend_pubkey(std::span(spend_pubkey).first<sp::COMPRESSED_PUBKEY_SIZE>(),
                                        payment.label, labeled) == sp::Status::Ok);
    append(payment.recipient, labeled);
    labels.emplace_back(payment.label, tweak);
    return payment;
}

Bytes create_outputs(const std::vector<Payment>& payments) {
    Bytes recipients;
    for (const Payment& payment : payments) {
        append(recipients, payment.recipient);
    }
    const Bytes smallest = from_hex(SMALLEST_OUTPOINT);
    const Bytes input_keys = from_hex(INPUT_KEYS);
    Bytes outputs(payments.size() * sp::XONLY_PUBKEY_SIZE);
    Bytes scratch(
        sp::sender_scratch_size(input_keys.size() / sp::SECRET_KEY_SIZE, payments.size()));
    const sp::SenderInputs inputs{
        .smallest_outpoint = std::span(smallest).first<sp::OUTPOINT_SIZE>(),
        .taproot_keys = {},
        .plain_keys = input_keys,
        .recipients = recipients};
    fuzz::require(sp::create_outputs(inputs, outputs, scratch) == sp::Status::Ok);
    return outputs;
}

// A light client gets the same output keys from the tweak data: for each k,
// the candidate for the spend public key that was paid.
void check_candidates(const Arguments& arguments, const std::vector<Payment>& payments,
                      std::span<const std::uint8_t> created) {
    std::array<std::uint8_t, sp::TWEAK_DATA_SIZE> tweak_data{};
    bool found = false;
    Bytes scratch(
        sp::tweak_data_scratch_size(arguments.input_pubkeys.size() / sp::COMPRESSED_PUBKEY_SIZE));
    fuzz::require(sp::create_tweak_data(
                      std::span(arguments.smallest_outpoint).first<sp::OUTPOINT_SIZE>(),
                      arguments.input_pubkeys, tweak_data, found, scratch) == sp::Status::Ok);
    fuzz::require(found);
    for (std::size_t k = 0; k < payments.size(); ++k) {
        const auto spend_pubkey =
            std::span(payments.at(k).recipient).last<sp::COMPRESSED_PUBKEY_SIZE>();
        Tweak t_k{};
        std::array<std::uint8_t, sp::XONLY_PUBKEY_SIZE> candidate{};
        fuzz::require(
            sp::create_candidate_outputs(std::span(arguments.scan_key).first<sp::SECRET_KEY_SIZE>(),
                                         tweak_data, spend_pubkey, static_cast<std::uint32_t>(k),
                                         t_k, candidate) == sp::Status::Ok);
        fuzz::require(std::ranges::equal(
            candidate, created.subspan(k * sp::XONLY_PUBKEY_SIZE, sp::XONLY_PUBKEY_SIZE)));
    }
}

void round_trip(fuzz::Input& input) {
    std::vector<Payment> payments(1 + (input.byte() % MAX_PAYMENTS));
    std::vector<std::pair<Label, Tweak>> labels;
    for (Payment& payment : payments) {
        payment = pay_to(input, labels);
    }
    const Bytes created = create_outputs(payments);

    Arguments arguments;
    for (std::size_t k = 0; k < payments.size(); ++k) {
        append(arguments.outputs,
               take_items(input, input.byte() % MAX_OTHER_OUTPUTS, sp::XONLY_PUBKEY_SIZE));
        append(arguments.outputs,
               std::span(created).subspan(k * sp::XONLY_PUBKEY_SIZE, sp::XONLY_PUBKEY_SIZE));
    }
    std::ranges::sort(labels);
    const auto repeated = std::ranges::unique(labels);
    labels.erase(repeated.begin(), repeated.end());
    for (const auto& [label, tweak] : labels) {
        append(arguments.labels, label);
        append(arguments.label_tweaks, tweak);
    }

    const Scan scan = run_scan(arguments);
    fuzz::require(scan.status == sp::Status::Ok && scan.count == payments.size());
    for (std::size_t k = 0; k < payments.size(); ++k) {
        const auto item = scan.item(k);
        fuzz::require(std::ranges::equal(
            item.first<sp::XONLY_PUBKEY_SIZE>(),
            std::span(created).subspan(k * sp::XONLY_PUBKEY_SIZE, sp::XONLY_PUBKEY_SIZE)));
        fuzz::require(std::ranges::equal(item.last<sp::LABEL_SIZE>(), payments.at(k).label));
    }
    check_candidates(arguments, payments, created);
}

// True if `item` is one of the items of `list`.
bool contains(std::span<const std::uint8_t> list, std::span<const std::uint8_t> item) {
    for (std::size_t at = 0; at + item.size() <= list.size(); at += item.size()) {
        if (std::ranges::equal(list.subspan(at, item.size()), item)) {
            return true;
        }
    }
    return false;
}

void raw(fuzz::Input& input) {
    Arguments arguments;
    arguments.smallest_outpoint = take_items(input, 1, sp::OUTPOINT_SIZE);
    arguments.input_pubkeys =
        take_items(input, input.byte() % MAX_RAW_ITEMS, sp::COMPRESSED_PUBKEY_SIZE);
    arguments.outputs = take_items(input, input.byte() % MAX_RAW_ITEMS, sp::XONLY_PUBKEY_SIZE);
    arguments.scan_key = take_items(input, 1, sp::SECRET_KEY_SIZE);
    arguments.spend_pubkey = take_items(input, 1, sp::COMPRESSED_PUBKEY_SIZE);
    const std::size_t labels = input.byte() % MAX_RAW_ITEMS;
    arguments.labels = take_items(input, labels, sp::LABEL_SIZE);
    arguments.label_tweaks = take_items(input, labels, sp::TWEAK_SIZE);

    const Scan scan = run_scan(arguments);
    switch (scan.status) {
        case sp::Status::Ok:
        case sp::Status::InvalidPublicKey:
        case sp::Status::InvalidSecretKey:
        case sp::Status::InvalidLabelTweak:
        case sp::Status::LabelsNotAscending:
            break;
        default:
            fuzz::require(false);
    }
    for (std::size_t k = 0; k < scan.count; ++k) {
        const auto item = scan.item(k);
        fuzz::require(contains(arguments.outputs, item.first<sp::XONLY_PUBKEY_SIZE>()));
        const auto label = item.last<sp::LABEL_SIZE>();
        fuzz::require(all_zero(label) || contains(arguments.labels, label));
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    fuzz::init();
    fuzz::Input input(data, size);
    if (input.byte() % 2 == 0) {
        round_trip(input);
    } else {
        raw(input);
    }
    return 0;
}
