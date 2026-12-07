// The only file that calls libsecp256k1.

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <ranges>
#include <span>
#include <string_view>
#include <type_traits>

#include <secp256k1.h>
#include <secp256k1_ecdh.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_silentpayments.h>

#include "core/context.hpp"
#include "core/keys.hpp"
#include "core/labels.hpp"
#include "core/light_client.hpp"
#include "core/limits.hpp"
#include "core/os_random.hpp"
#include "core/receiver.hpp"
#include "core/secure.hpp"
#include "core/sender.hpp"
#include "core/status.hpp"

namespace sp {

static_assert(K_MAX == SECP256K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT);
// libsecp256k1 takes keys, tweaks and labels as bare pointers to arrays of
// these sizes (seckey32, tweak32, out33 in its headers).
static_assert(SECRET_KEY_SIZE == 32);
static_assert(TWEAK_SIZE == 32);
static_assert(COMPRESSED_PUBKEY_SIZE == 33);
static_assert(LABEL_SIZE == 33);
// outpoint_smallest36 and output32.
static_assert(OUTPOINT_SIZE == 36);
static_assert(XONLY_PUBKEY_SIZE == 32);

namespace {

struct ContextHolder {
    secp256k1_context* ctx = nullptr;
    std::atomic<std::uint64_t> illegal_calls{0};
};

// The one mutable global: written by context_init(), read-only afterwards
// apart from the atomic counter.
ContextHolder g_context;  // NOLINT(cppcoreguidelines-avoid-non-const-global-variables)

// libsecp256k1 calls this instead of aborting when an argument breaks its API
// contract. We only count the event; CallGuard turns it into Status::Internal.
void on_illegal_argument(const char* /*message*/, void* data) noexcept {
    if (data == nullptr) {
        return;
    }
    auto* calls = static_cast<std::atomic<std::uint64_t>*>(data);
    calls->fetch_add(1, std::memory_order_relaxed);
}

// Brackets one or more libsecp256k1 calls. If the illegal-argument callback
// fired in between, possibly on another thread, the results must be discarded.
class CallGuard {
public:
    CallGuard() noexcept : before_(illegal_calls()) {}

    [[nodiscard]] bool clean() const noexcept { return illegal_calls() == before_; }

    // What to return for a failure under this guard. If the callback fired
    // too, a check of ours is missing, and that outranks the reason the
    // library gave.
    [[nodiscard]] Status outcome(Status status) const noexcept {
        return clean() ? status : Status::Internal;
    }

private:
    [[nodiscard]] static std::uint64_t illegal_calls() noexcept {
        return g_context.illegal_calls.load(std::memory_order_relaxed);
    }

    std::uint64_t before_;
};

// Breaks the API contract on purpose (an output buffer declared too small) and
// expects the callback to record it instead of the process aborting.
[[nodiscard]] bool illegal_callback_works(const secp256k1_context* ctx) noexcept {
    const CallGuard guard;
    const secp256k1_pubkey pubkey{};
    std::array<unsigned char, COMPRESSED_PUBKEY_SIZE> out{};
    std::size_t out_size = 0;
    if (secp256k1_ec_pubkey_serialize(ctx, out.data(), &out_size, &pubkey,
                                      SECP256K1_EC_COMPRESSED) != 0) {
        return false;
    }
    return !guard.clean();
}

[[nodiscard]] Status prepare_context(secp256k1_context* ctx) noexcept {
    secp256k1_context_set_illegal_callback(ctx, on_illegal_argument, &g_context.illegal_calls);

    SecretBytes<SECRET_KEY_SIZE> seed;
    if (const Status status = os_random(seed.bytes()); status != Status::Ok) {
        return status;
    }
    if (secp256k1_context_randomize(ctx, seed.bytes().data()) != 1) {
        return Status::Internal;
    }
    if (!illegal_callback_works(ctx)) {
        return Status::Internal;
    }
    return Status::Ok;
}

[[nodiscard]] bool parse_pubkey(secp256k1_pubkey& out, PublicKeyView in) noexcept {
    return secp256k1_ec_pubkey_parse(g_context.ctx, &out, in.data(), in.size()) == 1;
}

[[nodiscard]] Status serialize_pubkey(std::span<std::uint8_t, COMPRESSED_PUBKEY_SIZE> out,
                                      const secp256k1_pubkey& pubkey) noexcept {
    std::size_t size = out.size();
    if (secp256k1_ec_pubkey_serialize(g_context.ctx, out.data(), &size, &pubkey,
                                      SECP256K1_EC_COMPRESSED) != 1) {
        return Status::Internal;
    }
    if (size != out.size()) {
        return Status::Internal;
    }
    return Status::Ok;
}

// The part of create_label that talks to the library. The caller clears the
// outputs when this fails.
[[nodiscard]] Status make_label(SecretKeyView scan_key, std::uint32_t m,
                                std::span<std::uint8_t, LABEL_SIZE> label,
                                std::span<std::uint8_t, TWEAK_SIZE> label_tweak) noexcept {
    const CallGuard guard;
    if (secp256k1_ec_seckey_verify(g_context.ctx, scan_key.data()) != 1) {
        return guard.outcome(Status::InvalidSecretKey);
    }
    secp256k1_silentpayments_label parsed{};
    // With a valid scan key this fails only if the hash is not a valid scalar.
    if (secp256k1_silentpayments_recipient_label_create(g_context.ctx, &parsed, label_tweak.data(),
                                                        scan_key.data(), m) != 1) {
        return guard.outcome(Status::InvalidLabel);
    }
    if (secp256k1_silentpayments_recipient_label_serialize(g_context.ctx, label.data(), &parsed) !=
        1) {
        return Status::Internal;
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    return Status::Ok;
}

// The arrays secp256k1_silentpayments_sender_create_outputs takes, and the
// objects their pointers lead to. All of it lives in the caller's scratch.
struct SenderArrays {
    std::span<secp256k1_keypair> keypairs;
    std::span<const secp256k1_keypair*> keypair_ptrs;
    std::span<const unsigned char*> seckey_ptrs;
    std::span<secp256k1_silentpayments_recipient> recipients;
    std::span<const secp256k1_silentpayments_recipient*> recipient_ptrs;
    std::span<secp256k1_xonly_pubkey> outputs;
    std::span<secp256k1_xonly_pubkey*> output_ptrs;
};

struct SenderCounts {
    std::size_t taproot_keys = 0;
    std::size_t plain_keys = 0;
    std::size_t recipients = 0;
};

// The bytes one item of each array of SenderArrays takes: per taproot key, per
// other key and per recipient.
inline constexpr std::size_t SCRATCH_PER_TAPROOT_KEY =
    sizeof(secp256k1_keypair) + sizeof(const secp256k1_keypair*);
inline constexpr std::size_t SCRATCH_PER_PLAIN_KEY = sizeof(const unsigned char*);
inline constexpr std::size_t SCRATCH_PER_RECIPIENT =
    sizeof(secp256k1_silentpayments_recipient) + sizeof(const secp256k1_silentpayments_recipient*) +
    sizeof(secp256k1_xonly_pubkey) + sizeof(secp256k1_xonly_pubkey*);
// Each of the seven arrays may start with padding.
inline constexpr std::size_t SENDER_ARRAYS = 7;
inline constexpr std::size_t SENDER_SCRATCH_PADDING = SENDER_ARRAYS * alignof(std::max_align_t);
// The scratch of the largest call fits in a size_t with room to spare.
static_assert(MAX_INPUTS * (SCRATCH_PER_TAPROOT_KEY + SCRATCH_PER_PLAIN_KEY) < SIZE_MAX / 4);
static_assert(MAX_RECIPIENTS * SCRATCH_PER_RECIPIENT < SIZE_MAX / 4);

// Takes room for `count` objects of T from the front of `scratch`. The scratch
// is an array of bytes, and T is a C struct or a pointer, so the objects exist
// without a constructor call (implicit-lifetime types, C++20 [intro.object]).
// An empty result for a count above zero means the scratch is too small.
template <typename T>
[[nodiscard]] std::span<T> carve(std::span<std::uint8_t>& scratch, std::size_t count) noexcept {
    static_assert(std::is_trivially_copyable_v<T>);
    static_assert(std::is_trivially_destructible_v<T>);
    static_assert(alignof(T) <= alignof(std::max_align_t));
    void* where = scratch.data();
    std::size_t space = scratch.size();
    if (std::align(alignof(T), sizeof(T) * count, where, space) == nullptr) {
        return {};
    }
    scratch = scratch.last(space - (sizeof(T) * count));
    return {std::launder(static_cast<T*>(where)), count};
}

[[nodiscard]] Status carve_sender_arrays(SenderArrays& arrays, const SenderCounts& counts,
                                         std::span<std::uint8_t> scratch) noexcept {
    arrays.keypairs = carve<secp256k1_keypair>(scratch, counts.taproot_keys);
    arrays.keypair_ptrs = carve<const secp256k1_keypair*>(scratch, counts.taproot_keys);
    if (arrays.keypairs.size() != counts.taproot_keys ||
        arrays.keypair_ptrs.size() != counts.taproot_keys) {
        return Status::InvalidLength;
    }
    arrays.seckey_ptrs = carve<const unsigned char*>(scratch, counts.plain_keys);
    if (arrays.seckey_ptrs.size() != counts.plain_keys) {
        return Status::InvalidLength;
    }
    arrays.recipients = carve<secp256k1_silentpayments_recipient>(scratch, counts.recipients);
    arrays.recipient_ptrs =
        carve<const secp256k1_silentpayments_recipient*>(scratch, counts.recipients);
    if (arrays.recipients.size() != counts.recipients ||
        arrays.recipient_ptrs.size() != counts.recipients) {
        return Status::InvalidLength;
    }
    arrays.outputs = carve<secp256k1_xonly_pubkey>(scratch, counts.recipients);
    arrays.output_ptrs = carve<secp256k1_xonly_pubkey*>(scratch, counts.recipients);
    if (arrays.outputs.size() != counts.recipients ||
        arrays.output_ptrs.size() != counts.recipients) {
        return Status::InvalidLength;
    }
    return Status::Ok;
}

// The sizes of the lists must be whole numbers of items, and the counts
// within the limits of a transaction.
[[nodiscard]] Status count_sender_items(const SenderInputs& inputs, std::size_t outputs_size,
                                        SenderCounts& counts) noexcept {
    if (inputs.taproot_keys.size() % SECRET_KEY_SIZE != 0) {
        return Status::InvalidLength;
    }
    if (inputs.plain_keys.size() % SECRET_KEY_SIZE != 0) {
        return Status::InvalidLength;
    }
    if (inputs.recipients.size() % RECIPIENT_SIZE != 0) {
        return Status::InvalidLength;
    }
    counts.taproot_keys = inputs.taproot_keys.size() / SECRET_KEY_SIZE;
    counts.plain_keys = inputs.plain_keys.size() / SECRET_KEY_SIZE;
    counts.recipients = inputs.recipients.size() / RECIPIENT_SIZE;
    if (counts.taproot_keys > MAX_INPUTS || counts.plain_keys > MAX_INPUTS - counts.taproot_keys) {
        return Status::InvalidLength;
    }
    if (counts.recipients == 0 || counts.recipients > MAX_RECIPIENTS) {
        return Status::InvalidLength;
    }
    if (outputs_size != counts.recipients * XONLY_PUBKEY_SIZE) {
        return Status::InvalidLength;
    }
    // BIP-352, "Creating outputs": without an eligible input there is no
    // shared secret.
    if (counts.taproot_keys + counts.plain_keys == 0) {
        return Status::NoInputKeys;
    }
    return Status::Ok;
}

[[nodiscard]] PublicKeyView scan_pubkey_of(std::span<const std::uint8_t> recipients,
                                           std::size_t index) noexcept {
    return recipients.subspan(index * RECIPIENT_SIZE).first<COMPRESSED_PUBKEY_SIZE>();
}

[[nodiscard]] Status parse_recipients(std::span<const std::uint8_t> encoded,
                                      SenderArrays& arrays) noexcept {
    for (std::size_t i = 0; i < arrays.recipients.size(); ++i) {
        secp256k1_silentpayments_recipient& recipient = arrays.recipients[i];
        const auto item = encoded.subspan(i * RECIPIENT_SIZE, RECIPIENT_SIZE);
        if (!parse_pubkey(recipient.scan_pubkey, item.first<COMPRESSED_PUBKEY_SIZE>())) {
            return Status::InvalidPublicKey;
        }
        if (!parse_pubkey(recipient.spend_pubkey, item.last<COMPRESSED_PUBKEY_SIZE>())) {
            return Status::InvalidPublicKey;
        }
        // The library wants the position of each recipient in the array.
        recipient.index = i;
        arrays.recipient_ptrs[i] = &recipient;
        arrays.output_ptrs[i] = &arrays.outputs[i];
    }
    return Status::Ok;
}

// BIP-352, "Creating outputs": fail if a group has more than K_max
// recipients. The library fails as well, but with the same result as for
// keys that sum to zero, so the group sizes are counted here first. This
// orders `recipient_ptrs` by scan key; the caller puts them back.
[[nodiscard]] Status check_group_sizes(std::span<const std::uint8_t> encoded,
                                       SenderArrays& arrays) noexcept {
    const auto by_scan_key = [encoded](const secp256k1_silentpayments_recipient* left,
                                       const secp256k1_silentpayments_recipient* right) noexcept {
        return std::ranges::lexicographical_compare(scan_pubkey_of(encoded, left->index),
                                                    scan_pubkey_of(encoded, right->index));
    };
    std::ranges::sort(arrays.recipient_ptrs, by_scan_key);
    std::size_t group_size = 0;
    for (std::size_t i = 0; i < arrays.recipient_ptrs.size(); ++i) {
        const bool same_group =
            i > 0 &&
            std::ranges::equal(scan_pubkey_of(encoded, arrays.recipient_ptrs[i - 1]->index),
                               scan_pubkey_of(encoded, arrays.recipient_ptrs[i]->index));
        group_size = same_group ? group_size + 1 : 1;
        if (group_size > K_MAX) {
            return Status::RecipientGroupTooLarge;
        }
    }
    return Status::Ok;
}

// Checks every secret key and builds what the library takes: a keypair for a
// taproot key, so that it can negate a key with an odd Y, and a pointer for
// each of the others.
[[nodiscard]] Status load_input_keys(const SenderInputs& inputs, SenderArrays& arrays) noexcept {
    for (std::size_t i = 0; i < arrays.seckey_ptrs.size(); ++i) {
        const auto key = inputs.plain_keys.subspan(i * SECRET_KEY_SIZE, SECRET_KEY_SIZE);
        if (secp256k1_ec_seckey_verify(g_context.ctx, key.data()) != 1) {
            return Status::InvalidSecretKey;
        }
        arrays.seckey_ptrs[i] = key.data();
    }
    for (std::size_t i = 0; i < arrays.keypairs.size(); ++i) {
        const auto key = inputs.taproot_keys.subspan(i * SECRET_KEY_SIZE, SECRET_KEY_SIZE);
        // Fails for a key that is zero or not below the group order.
        if (secp256k1_keypair_create(g_context.ctx, &arrays.keypairs[i], key.data()) != 1) {
            return Status::InvalidSecretKey;
        }
        arrays.keypair_ptrs[i] = &arrays.keypairs[i];
    }
    return Status::Ok;
}

[[nodiscard]] Status serialize_outputs(std::span<std::uint8_t> out,
                                       const SenderArrays& arrays) noexcept {
    for (std::size_t i = 0; i < arrays.outputs.size(); ++i) {
        const auto key = out.subspan(i * XONLY_PUBKEY_SIZE, XONLY_PUBKEY_SIZE);
        if (secp256k1_xonly_pubkey_serialize(g_context.ctx, key.data(), &arrays.outputs[i]) != 1) {
            return Status::Internal;
        }
    }
    return Status::Ok;
}

// Public data first: the recipients are parsed and the groups counted before
// a secret key is read.
[[nodiscard]] Status prepare_sender(const SenderInputs& inputs, SenderArrays& arrays) noexcept {
    if (const Status status = parse_recipients(inputs.recipients, arrays); status != Status::Ok) {
        return status;
    }
    // A group cannot be too large when the whole list is not.
    if (arrays.recipients.size() > K_MAX) {
        const Status status = check_group_sizes(inputs.recipients, arrays);
        if (status != Status::Ok) {
            return status;
        }
        // The library checks that recipient i is at position i.
        for (std::size_t i = 0; i < arrays.recipients.size(); ++i) {
            arrays.recipient_ptrs[i] = &arrays.recipients[i];
        }
    }
    return load_input_keys(inputs, arrays);
}

// The part of create_outputs that talks to the library. The caller wipes the
// scratch, and the outputs when this fails.
[[nodiscard]] Status make_outputs(const SenderInputs& inputs, std::span<std::uint8_t> outputs,
                                  std::span<std::uint8_t> scratch) noexcept {
    SenderCounts counts;
    if (const Status status = count_sender_items(inputs, outputs.size(), counts);
        status != Status::Ok) {
        return status;
    }
    SenderArrays arrays;
    if (const Status status = carve_sender_arrays(arrays, counts, scratch); status != Status::Ok) {
        return status;
    }
    const CallGuard guard;
    if (const Status status = prepare_sender(inputs, arrays); status != Status::Ok) {
        return guard.outcome(status);
    }
    // The library takes a null pointer, not an empty array, for a kind of key
    // that does not occur.
    const secp256k1_keypair* const* keypairs =
        arrays.keypair_ptrs.empty() ? nullptr : arrays.keypair_ptrs.data();
    const unsigned char* const* seckeys =
        arrays.seckey_ptrs.empty() ? nullptr : arrays.seckey_ptrs.data();
    if (secp256k1_silentpayments_sender_create_outputs(
            g_context.ctx, arrays.output_ptrs.data(), arrays.recipient_ptrs.data(),
            arrays.recipient_ptrs.size(), inputs.smallest_outpoint.data(), keypairs,
            arrays.keypair_ptrs.size(), seckeys, arrays.seckey_ptrs.size()) != 1) {
        return guard.outcome(Status::OutputCreationFailed);
    }
    if (const Status status = serialize_outputs(outputs, arrays); status != Status::Ok) {
        return status;
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    return Status::Ok;
}

// The arrays the two receiving functions of the library take, and the objects
// their pointers lead to. All of it lives in the caller's scratch.
struct ScanArrays {
    std::span<secp256k1_pubkey> input_pubkeys;
    std::span<const secp256k1_pubkey*> input_pubkey_ptrs;
    // The outputs that are valid keys, and how many of them there are.
    std::span<secp256k1_xonly_pubkey> outputs;
    std::span<const secp256k1_xonly_pubkey*> output_ptrs;
    std::size_t valid_outputs = 0;
    std::span<secp256k1_silentpayments_found_output> found;
    std::span<secp256k1_silentpayments_found_output*> found_ptrs;
};

struct ScanCounts {
    std::size_t input_pubkeys = 0;
    std::size_t outputs = 0;
    std::size_t labels = 0;
};

inline constexpr std::size_t SCRATCH_PER_INPUT_PUBKEY =
    sizeof(secp256k1_pubkey) + sizeof(const secp256k1_pubkey*);
// The library wants a found-output object for every output it is given.
inline constexpr std::size_t SCRATCH_PER_OUTPUT =
    sizeof(secp256k1_xonly_pubkey) + sizeof(const secp256k1_xonly_pubkey*) +
    sizeof(secp256k1_silentpayments_found_output) + sizeof(secp256k1_silentpayments_found_output*);
inline constexpr std::size_t SCAN_ARRAYS = 6;
inline constexpr std::size_t SCAN_SCRATCH_PADDING = SCAN_ARRAYS * alignof(std::max_align_t);
static_assert(MAX_INPUTS * SCRATCH_PER_INPUT_PUBKEY < SIZE_MAX / 4);
static_assert(MAX_TAPROOT_OUTPUTS * SCRATCH_PER_OUTPUT < SIZE_MAX / 4);
// n_found_outputs is a uint32_t.
static_assert(K_MAX <= UINT32_MAX);

// The label table of one scan, for the lookup callback.
struct LabelTable {
    std::span<const std::uint8_t> labels;
    std::span<const std::uint8_t> tweaks;

    [[nodiscard]] LabelView label(std::size_t index) const noexcept {
        return labels.subspan(index * LABEL_SIZE).first<LABEL_SIZE>();
    }
    [[nodiscard]] std::span<const std::uint8_t, TWEAK_SIZE> tweak(
        std::size_t index) const noexcept {
        return tweaks.subspan(index * TWEAK_SIZE).first<TWEAK_SIZE>();
    }
};

// secp256k1_silentpayments_label_lookup: the tweak of a label, or null if the
// label is not in the table. The table is in ascending order, which
// check_label_table has made sure of.
const unsigned char* lookup_label(const unsigned char* label33, const void* context) noexcept {
    if (label33 == nullptr || context == nullptr) {
        return nullptr;
    }
    const auto* table = static_cast<const LabelTable*>(context);
    const LabelView wanted(label33, LABEL_SIZE);
    const auto indices = std::views::iota(std::size_t{0}, table->labels.size() / LABEL_SIZE);
    const auto position =
        std::ranges::lower_bound(indices, wanted, std::ranges::lexicographical_compare,
                                 [table](std::size_t index) { return table->label(index); });
    if (position == indices.end()) {
        return nullptr;
    }
    if (!std::ranges::equal(table->label(*position), wanted)) {
        return nullptr;
    }
    return table->tweak(*position).data();
}

// The sizes of the lists must be whole numbers of items, and the counts
// within the limits of a transaction.
[[nodiscard]] Status count_scan_items(const ScanInputs& inputs, std::size_t found_size,
                                      ScanCounts& counts) noexcept {
    if (inputs.input_pubkeys.size() % COMPRESSED_PUBKEY_SIZE != 0) {
        return Status::InvalidLength;
    }
    if (inputs.outputs.size() % XONLY_PUBKEY_SIZE != 0) {
        return Status::InvalidLength;
    }
    if (inputs.labels.size() % LABEL_SIZE != 0) {
        return Status::InvalidLength;
    }
    counts.input_pubkeys = inputs.input_pubkeys.size() / COMPRESSED_PUBKEY_SIZE;
    counts.outputs = inputs.outputs.size() / XONLY_PUBKEY_SIZE;
    counts.labels = inputs.labels.size() / LABEL_SIZE;
    if (counts.input_pubkeys > MAX_INPUTS || counts.outputs > MAX_TAPROOT_OUTPUTS) {
        return Status::InvalidLength;
    }
    if (counts.labels > MAX_LABELS) {
        return Status::InvalidLength;
    }
    if (inputs.label_tweaks.size() != counts.labels * TWEAK_SIZE) {
        return Status::InvalidLength;
    }
    if (found_size != max_found_outputs(counts.outputs) * FOUND_OUTPUT_SIZE) {
        return Status::InvalidLength;
    }
    return Status::Ok;
}

[[nodiscard]] Status carve_scan_arrays(ScanArrays& arrays, const ScanCounts& counts,
                                       std::span<std::uint8_t> scratch) noexcept {
    arrays.input_pubkeys = carve<secp256k1_pubkey>(scratch, counts.input_pubkeys);
    arrays.input_pubkey_ptrs = carve<const secp256k1_pubkey*>(scratch, counts.input_pubkeys);
    if (arrays.input_pubkeys.size() != counts.input_pubkeys ||
        arrays.input_pubkey_ptrs.size() != counts.input_pubkeys) {
        return Status::InvalidLength;
    }
    arrays.outputs = carve<secp256k1_xonly_pubkey>(scratch, counts.outputs);
    arrays.output_ptrs = carve<const secp256k1_xonly_pubkey*>(scratch, counts.outputs);
    if (arrays.outputs.size() != counts.outputs || arrays.output_ptrs.size() != counts.outputs) {
        return Status::InvalidLength;
    }
    arrays.found = carve<secp256k1_silentpayments_found_output>(scratch, counts.outputs);
    arrays.found_ptrs = carve<secp256k1_silentpayments_found_output*>(scratch, counts.outputs);
    if (arrays.found.size() != counts.outputs || arrays.found_ptrs.size() != counts.outputs) {
        return Status::InvalidLength;
    }
    return Status::Ok;
}

// Parses the input public keys, and the outputs that are keys. BIP-352,
// "Scanning", has the recipient look at taproot outputs; one whose key is not
// the x coordinate of a point cannot be a silent payment and is left out.
[[nodiscard]] Status parse_transaction_keys(const ScanInputs& inputs, ScanArrays& arrays) noexcept {
    for (std::size_t i = 0; i < arrays.input_pubkeys.size(); ++i) {
        const auto key = inputs.input_pubkeys.subspan(i * COMPRESSED_PUBKEY_SIZE)
                             .first<COMPRESSED_PUBKEY_SIZE>();
        if (!parse_pubkey(arrays.input_pubkeys[i], key)) {
            return Status::InvalidPublicKey;
        }
        arrays.input_pubkey_ptrs[i] = &arrays.input_pubkeys[i];
    }
    arrays.valid_outputs = 0;
    for (std::size_t i = 0; i < arrays.outputs.size(); ++i) {
        const auto key = inputs.outputs.subspan(i * XONLY_PUBKEY_SIZE, XONLY_PUBKEY_SIZE);
        secp256k1_xonly_pubkey& parsed = arrays.outputs[arrays.valid_outputs];
        if (secp256k1_xonly_pubkey_parse(g_context.ctx, &parsed, key.data()) != 1) {
            continue;
        }
        arrays.output_ptrs[arrays.valid_outputs] = &parsed;
        arrays.found_ptrs[arrays.valid_outputs] = &arrays.found[arrays.valid_outputs];
        ++arrays.valid_outputs;
    }
    return Status::Ok;
}

// libsecp256k1 v0.8.0 takes whatever tweak the lookup returns and reduces it
// modulo the group order; later versions treat a tweak that is out of range
// as an illegal argument. So every tweak is checked before a scan, and the
// order of the labels, which the lookup relies on.
[[nodiscard]] Status check_label_table(const LabelTable& table) noexcept {
    const std::size_t count = table.labels.size() / LABEL_SIZE;
    for (std::size_t i = 0; i < count; ++i) {
        if (i > 0 && !std::ranges::lexicographical_compare(table.label(i - 1), table.label(i))) {
            return Status::LabelsNotAscending;
        }
        if (secp256k1_ec_seckey_verify(g_context.ctx, table.tweak(i).data()) != 1) {
            return Status::InvalidLabelTweak;
        }
    }
    return Status::Ok;
}

// Writes the found outputs in the form receiver.hpp describes.
[[nodiscard]] Status serialize_found(std::span<std::uint8_t> out, const ScanArrays& arrays,
                                     std::size_t found_count) noexcept {
    if (found_count > arrays.valid_outputs || found_count * FOUND_OUTPUT_SIZE > out.size()) {
        return Status::Internal;
    }
    for (std::size_t i = 0; i < found_count; ++i) {
        const secp256k1_silentpayments_found_output& found = arrays.found[i];
        const auto item = out.subspan(i * FOUND_OUTPUT_SIZE, FOUND_OUTPUT_SIZE);
        if (secp256k1_xonly_pubkey_serialize(g_context.ctx, item.data(), &found.output) != 1) {
            return Status::Internal;
        }
        std::ranges::copy(found.tweak, item.subspan(XONLY_PUBKEY_SIZE).begin());
        const auto label = item.last<LABEL_SIZE>();
        if (found.found_with_label == 0) {
            std::ranges::fill(label, std::uint8_t{0});
            continue;
        }
        if (secp256k1_silentpayments_recipient_label_serialize(g_context.ctx, label.data(),
                                                               &found.label) != 1) {
            return Status::Internal;
        }
    }
    return Status::Ok;
}

// Everything that can be refused is checked here, public data first and the
// scan key last.
[[nodiscard]] Status prepare_scan(const ScanInputs& inputs, const LabelTable& table,
                                  ScanArrays& arrays, secp256k1_pubkey& spend_pubkey) noexcept {
    if (const Status status = parse_transaction_keys(inputs, arrays); status != Status::Ok) {
        return status;
    }
    if (!parse_pubkey(spend_pubkey, inputs.spend_pubkey)) {
        return Status::InvalidPublicKey;
    }
    if (const Status status = check_label_table(table); status != Status::Ok) {
        return status;
    }
    if (secp256k1_ec_seckey_verify(g_context.ctx, inputs.scan_key.data()) != 1) {
        return Status::InvalidSecretKey;
    }
    return Status::Ok;
}

// The two library calls of a scan. `found_count` stays zero for a transaction
// that is not a silent payment.
[[nodiscard]] Status run_scan(const ScanInputs& inputs, const LabelTable& table,
                              const ScanArrays& arrays, const secp256k1_pubkey& spend_pubkey,
                              std::size_t& found_count) noexcept {
    if (arrays.input_pubkeys.empty() || arrays.valid_outputs == 0) {
        return Status::Ok;
    }
    // BIP-352, "Scanning": A = A_1 + ... + A_n and input_hash. A taproot key
    // comes as a compressed key with an even Y, which is the point its x-only
    // form stands for, so every key goes in as a full public key. This fails
    // if the keys sum to the point at infinity.
    secp256k1_silentpayments_prevouts_summary summary{};
    if (secp256k1_silentpayments_recipient_prevouts_summary_create(
            g_context.ctx, &summary, inputs.smallest_outpoint.data(), nullptr, 0,
            arrays.input_pubkey_ptrs.data(), arrays.input_pubkey_ptrs.size()) != 1) {
        return Status::Ok;
    }
    const bool with_labels = !table.labels.empty();
    std::uint32_t found = 0;
    // The arguments were checked by prepare_scan. What is left to fail is a
    // hash that is not a valid scalar, or an output tweak that cancels the
    // spend key: neither happens by chance, and nobody else picks the keys.
    if (secp256k1_silentpayments_recipient_scan_outputs(
            g_context.ctx, arrays.found_ptrs.data(), &found, arrays.output_ptrs.data(),
            arrays.valid_outputs, inputs.scan_key.data(), &summary, &spend_pubkey,
            with_labels ? lookup_label : nullptr, with_labels ? &table : nullptr) != 1) {
        return Status::Internal;
    }
    found_count = found;
    return Status::Ok;
}

// The part of scan_outputs that talks to the library. The caller wipes the
// scratch, and the found outputs when this fails.
[[nodiscard]] Status find_outputs(const ScanInputs& inputs, std::span<std::uint8_t> found,
                                  std::size_t& found_count,
                                  std::span<std::uint8_t> scratch) noexcept {
    ScanCounts counts;
    if (const Status status = count_scan_items(inputs, found.size(), counts);
        status != Status::Ok) {
        return status;
    }
    ScanArrays arrays;
    if (const Status status = carve_scan_arrays(arrays, counts, scratch); status != Status::Ok) {
        return status;
    }
    const LabelTable table{.labels = inputs.labels, .tweaks = inputs.label_tweaks};
    const CallGuard guard;
    secp256k1_pubkey spend_pubkey{};
    if (const Status status = prepare_scan(inputs, table, arrays, spend_pubkey);
        status != Status::Ok) {
        return guard.outcome(status);
    }
    if (const Status status = run_scan(inputs, table, arrays, spend_pubkey, found_count);
        status != Status::Ok) {
        return status;
    }
    if (const Status status = serialize_found(found, arrays, found_count); status != Status::Ok) {
        return status;
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    return Status::Ok;
}

// BIP-352 hashes with BIP-340 tagged hashes under these tags: input_hash and
// t_k ("Creating outputs" and "Scanning").
constexpr std::string_view INPUTS_TAG = "BIP0352/Inputs";
constexpr std::string_view SHARED_SECRET_TAG = "BIP0352/SharedSecret";
// ser_32(k): four bytes, most significant first.
constexpr std::size_t K_SIZE = 4;
constexpr std::size_t BITS_PER_BYTE = 8;
// SEC 1: the first byte of a compressed point with an even Y; odd adds one.
constexpr unsigned char EVEN_Y_PREFIX = 0x02;

template <std::size_t N>
consteval std::array<unsigned char, N> tag_bytes(std::string_view tag) {
    std::array<unsigned char, N> bytes{};
    for (std::size_t i = 0; i < N; ++i) {
        bytes.at(i) = static_cast<unsigned char>(tag.at(i));
    }
    return bytes;
}

constexpr auto INPUTS_TAG_BYTES = tag_bytes<INPUTS_TAG.size()>(INPUTS_TAG);
constexpr auto SHARED_SECRET_TAG_BYTES = tag_bytes<SHARED_SECRET_TAG.size()>(SHARED_SECRET_TAG);

inline constexpr std::size_t TWEAK_DATA_ARRAYS = 2;
inline constexpr std::size_t TWEAK_DATA_SCRATCH_PADDING =
    TWEAK_DATA_ARRAYS * alignof(std::max_align_t);

// Parses the input public keys into the scratch and adds them up: A in
// BIP-352, "Scanning". `found` stays false if there are none or the sum is
// the point at infinity.
[[nodiscard]] Status sum_input_pubkeys(std::span<const std::uint8_t> input_pubkeys,
                                       secp256k1_pubkey& sum, bool& found,
                                       std::span<std::uint8_t> scratch) noexcept {
    if (input_pubkeys.size() % COMPRESSED_PUBKEY_SIZE != 0) {
        return Status::InvalidLength;
    }
    const std::size_t count = input_pubkeys.size() / COMPRESSED_PUBKEY_SIZE;
    if (count > MAX_INPUTS) {
        return Status::InvalidLength;
    }
    const std::span<secp256k1_pubkey> keys = carve<secp256k1_pubkey>(scratch, count);
    const std::span<const secp256k1_pubkey*> pointers =
        carve<const secp256k1_pubkey*>(scratch, count);
    if (keys.size() != count || pointers.size() != count) {
        return Status::InvalidLength;
    }
    for (std::size_t i = 0; i < count; ++i) {
        const auto key =
            input_pubkeys.subspan(i * COMPRESSED_PUBKEY_SIZE).first<COMPRESSED_PUBKEY_SIZE>();
        if (!parse_pubkey(keys[i], key)) {
            return Status::InvalidPublicKey;
        }
        pointers[i] = &keys[i];
    }
    found = count > 0 &&
            secp256k1_ec_pubkey_combine(g_context.ctx, &sum, pointers.data(), pointers.size()) == 1;
    return Status::Ok;
}

// The part of create_tweak_data that talks to the library.
[[nodiscard]] Status make_tweak_data(std::span<const std::uint8_t, OUTPOINT_SIZE> smallest_outpoint,
                                     std::span<const std::uint8_t> input_pubkeys,
                                     std::span<std::uint8_t, TWEAK_DATA_SIZE> tweak_data,
                                     bool& found, std::span<std::uint8_t> scratch) noexcept {
    const CallGuard guard;
    secp256k1_pubkey point{};
    bool has_sum = false;
    if (const Status status = sum_input_pubkeys(input_pubkeys, point, has_sum, scratch);
        status != Status::Ok || !has_sum) {
        return guard.outcome(status);
    }
    // BIP-352, "Scanning": input_hash = hash_BIP0352/Inputs(outpoint_L || A).
    std::array<std::uint8_t, OUTPOINT_SIZE + COMPRESSED_PUBKEY_SIZE> message{};
    std::ranges::copy(smallest_outpoint, message.begin());
    if (const Status status =
            serialize_pubkey(std::span(message).last<COMPRESSED_PUBKEY_SIZE>(), point);
        status != Status::Ok) {
        return status;
    }
    std::array<std::uint8_t, TWEAK_SIZE> input_hash{};
    if (secp256k1_tagged_sha256(g_context.ctx, input_hash.data(), INPUTS_TAG_BYTES.data(),
                                INPUTS_TAG_BYTES.size(), message.data(), message.size()) != 1) {
        return Status::Internal;
    }
    // BIP-352, "Tweak Data": input_hash * A. This fails only if input_hash is
    // not a valid scalar, which prevouts_summary_create treats the same as a
    // sum at infinity: the transaction is not a silent payment.
    if (secp256k1_ec_pubkey_tweak_mul(g_context.ctx, &point, input_hash.data()) != 1) {
        return guard.outcome(Status::Ok);
    }
    if (const Status status = serialize_pubkey(tweak_data, point); status != Status::Ok) {
        return status;
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    found = true;
    return Status::Ok;
}

// secp256k1_ecdh_hash_function that returns the shared point itself,
// compressed: ser_P(ecdh_shared_secret) of BIP-352. It sees a secret, so the
// prefix is computed without a branch.
int copy_compressed_point(unsigned char* output, const unsigned char* x32, const unsigned char* y32,
                          void* /*data*/) noexcept {
    if (output == nullptr || x32 == nullptr || y32 == nullptr) {
        return 0;
    }
    const std::span<unsigned char, COMPRESSED_PUBKEY_SIZE> out(output, COMPRESSED_PUBKEY_SIZE);
    const std::span<const unsigned char, XONLY_PUBKEY_SIZE> x(x32, XONLY_PUBKEY_SIZE);
    const std::span<const unsigned char, XONLY_PUBKEY_SIZE> y(y32, XONLY_PUBKEY_SIZE);
    out.front() = static_cast<unsigned char>(EVEN_Y_PREFIX | (y.back() & 1U));
    std::ranges::copy(x, out.subspan(1).begin());
    return 1;
}

// BIP-352, "Scanning": t_k = hash_BIP0352/SharedSecret(
// ser_P(ecdh_shared_secret) || ser_32(k)), with ecdh_shared_secret =
// b_scan * (input_hash * A).
[[nodiscard]] Status make_t_k(SecretKeyView scan_key, const secp256k1_pubkey& tweak_point,
                              std::uint32_t k, std::span<std::uint8_t, TWEAK_SIZE> t_k) noexcept {
    SecretBytes<COMPRESSED_PUBKEY_SIZE + K_SIZE> message;
    const std::span<std::uint8_t, COMPRESSED_PUBKEY_SIZE + K_SIZE> bytes = message.bytes();
    if (secp256k1_ecdh(g_context.ctx, bytes.data(), &tweak_point, scan_key.data(),
                       copy_compressed_point, nullptr) != 1) {
        return Status::Internal;
    }
    for (std::size_t i = 0; i < K_SIZE; ++i) {
        const std::size_t shift = (K_SIZE - 1 - i) * BITS_PER_BYTE;
        bytes[COMPRESSED_PUBKEY_SIZE + i] = static_cast<std::uint8_t>(k >> shift);
    }
    if (secp256k1_tagged_sha256(g_context.ctx, t_k.data(), SHARED_SECRET_TAG_BYTES.data(),
                                SHARED_SECRET_TAG_BYTES.size(), bytes.data(), bytes.size()) != 1) {
        return Status::Internal;
    }
    // Not a valid scalar only with negligible probability.
    if (secp256k1_ec_seckey_verify(g_context.ctx, t_k.data()) != 1) {
        return Status::Internal;
    }
    return Status::Ok;
}

// The part of create_candidate_outputs that talks to the library. Public
// data is checked first, then the scan key.
[[nodiscard]] Status make_candidates(SecretKeyView scan_key, TweakDataView tweak_data,
                                     std::span<const std::uint8_t> spend_pubkeys, std::uint32_t k,
                                     std::span<std::uint8_t, TWEAK_SIZE> t_k,
                                     std::span<std::uint8_t> candidates) noexcept {
    if (spend_pubkeys.size() % COMPRESSED_PUBKEY_SIZE != 0) {
        return Status::InvalidLength;
    }
    const std::size_t count = spend_pubkeys.size() / COMPRESSED_PUBKEY_SIZE;
    if (count > MAX_SPEND_PUBKEYS || candidates.size() != count * XONLY_PUBKEY_SIZE) {
        return Status::InvalidLength;
    }
    if (k >= K_MAX) {
        return Status::KTooLarge;
    }
    const CallGuard guard;
    secp256k1_pubkey tweak_point{};
    if (!parse_pubkey(tweak_point, tweak_data)) {
        return guard.outcome(Status::InvalidPublicKey);
    }
    secp256k1_pubkey candidate{};
    for (std::size_t i = 0; i < count; ++i) {
        const auto key =
            spend_pubkeys.subspan(i * COMPRESSED_PUBKEY_SIZE).first<COMPRESSED_PUBKEY_SIZE>();
        if (!parse_pubkey(candidate, key)) {
            return guard.outcome(Status::InvalidPublicKey);
        }
    }
    if (secp256k1_ec_seckey_verify(g_context.ctx, scan_key.data()) != 1) {
        return guard.outcome(Status::InvalidSecretKey);
    }
    if (const Status status = make_t_k(scan_key, tweak_point, k, t_k); status != Status::Ok) {
        return status;
    }
    // P_k = B + t_k * G, for B_spend and for each B_m. The addition fails only
    // if B = -t_k * G, which has negligible probability.
    for (std::size_t i = 0; i < count; ++i) {
        const auto key =
            spend_pubkeys.subspan(i * COMPRESSED_PUBKEY_SIZE).first<COMPRESSED_PUBKEY_SIZE>();
        secp256k1_xonly_pubkey output{};
        if (!parse_pubkey(candidate, key) ||
            secp256k1_ec_pubkey_tweak_add(g_context.ctx, &candidate, t_k.data()) != 1 ||
            secp256k1_xonly_pubkey_from_pubkey(g_context.ctx, &output, nullptr, &candidate) != 1 ||
            secp256k1_xonly_pubkey_serialize(
                g_context.ctx, candidates.subspan(i * XONLY_PUBKEY_SIZE).data(), &output) != 1) {
            return Status::Internal;
        }
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    return Status::Ok;
}

}  // namespace

Status check_public_key(PublicKeyView key) noexcept {
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const CallGuard guard;
    secp256k1_pubkey parsed{};
    if (!parse_pubkey(parsed, key)) {
        return guard.outcome(Status::InvalidPublicKey);
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    return Status::Ok;
}

Status create_public_key(SecretKeyView secret_key,
                         std::span<std::uint8_t, COMPRESSED_PUBKEY_SIZE> public_key) noexcept {
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const CallGuard guard;
    secp256k1_pubkey point{};
    // Fails only for a key that is zero or not below the group order.
    if (secp256k1_ec_pubkey_create(g_context.ctx, &point, secret_key.data()) != 1) {
        return guard.outcome(Status::InvalidSecretKey);
    }
    if (const Status status = serialize_pubkey(public_key, point); status != Status::Ok) {
        return status;
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    return Status::Ok;
}

Status create_label(SecretKeyView scan_key, std::uint32_t m,
                    std::span<std::uint8_t, LABEL_SIZE> label,
                    std::span<std::uint8_t, TWEAK_SIZE> label_tweak) noexcept {
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const Status status = make_label(scan_key, m, label, label_tweak);
    if (status != Status::Ok) {
        secure_wipe(label);
        secure_wipe(label_tweak);
        return status;
    }
    return Status::Ok;
}

Status create_labeled_spend_pubkey(
    PublicKeyView spend_pubkey, LabelView label,
    std::span<std::uint8_t, COMPRESSED_PUBKEY_SIZE> labeled_spend_pubkey) noexcept {
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const CallGuard guard;
    secp256k1_pubkey spend{};
    if (!parse_pubkey(spend, spend_pubkey)) {
        return guard.outcome(Status::InvalidPublicKey);
    }
    secp256k1_silentpayments_label parsed_label{};
    if (secp256k1_silentpayments_recipient_label_parse(g_context.ctx, &parsed_label,
                                                       label.data()) != 1) {
        return guard.outcome(Status::InvalidLabel);
    }
    secp256k1_pubkey labeled{};
    if (secp256k1_silentpayments_recipient_create_labeled_spend_pubkey(
            g_context.ctx, &labeled, &spend, &parsed_label) != 1) {
        return guard.outcome(Status::PointAtInfinity);
    }
    if (const Status status = serialize_pubkey(labeled_spend_pubkey, labeled);
        status != Status::Ok) {
        return status;
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    return Status::Ok;
}

std::size_t sender_scratch_size(std::size_t input_keys, std::size_t recipients) noexcept {
    if (input_keys > MAX_INPUTS) {
        return 0;
    }
    if (recipients > MAX_RECIPIENTS) {
        return 0;
    }
    return (input_keys * std::max(SCRATCH_PER_TAPROOT_KEY, SCRATCH_PER_PLAIN_KEY)) +
           (recipients * SCRATCH_PER_RECIPIENT) + SENDER_SCRATCH_PADDING;
}

Status create_outputs(const SenderInputs& inputs, std::span<std::uint8_t> outputs,
                      std::span<std::uint8_t> scratch) noexcept {
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const Status status = make_outputs(inputs, outputs, scratch);
    // The keypairs in the scratch hold the taproot secret keys.
    secure_wipe(scratch);
    if (status != Status::Ok) {
        secure_wipe(outputs);
        return status;
    }
    return Status::Ok;
}

std::size_t scan_scratch_size(std::size_t input_pubkeys, std::size_t outputs) noexcept {
    if (input_pubkeys > MAX_INPUTS) {
        return 0;
    }
    if (outputs > MAX_TAPROOT_OUTPUTS) {
        return 0;
    }
    return (input_pubkeys * SCRATCH_PER_INPUT_PUBKEY) + (outputs * SCRATCH_PER_OUTPUT) +
           SCAN_SCRATCH_PADDING;
}

Status scan_outputs(const ScanInputs& inputs, std::span<std::uint8_t> found,
                    std::size_t& found_count, std::span<std::uint8_t> scratch) noexcept {
    found_count = 0;
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const Status status = find_outputs(inputs, found, found_count, scratch);
    // The found-output objects in the scratch hold the tweaks.
    secure_wipe(scratch);
    if (status != Status::Ok) {
        secure_wipe(found);
        found_count = 0;
        return status;
    }
    return Status::Ok;
}

std::size_t tweak_data_scratch_size(std::size_t input_pubkeys) noexcept {
    if (input_pubkeys > MAX_INPUTS) {
        return 0;
    }
    return (input_pubkeys * SCRATCH_PER_INPUT_PUBKEY) + TWEAK_DATA_SCRATCH_PADDING;
}

Status create_tweak_data(std::span<const std::uint8_t, OUTPOINT_SIZE> smallest_outpoint,
                         std::span<const std::uint8_t> input_pubkeys,
                         std::span<std::uint8_t, TWEAK_DATA_SIZE> tweak_data, bool& found,
                         std::span<std::uint8_t> scratch) noexcept {
    found = false;
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const Status status =
        make_tweak_data(smallest_outpoint, input_pubkeys, tweak_data, found, scratch);
    secure_wipe(scratch);
    if (status != Status::Ok || !found) {
        found = false;
        std::ranges::fill(tweak_data, std::uint8_t{0});
        return status;
    }
    return Status::Ok;
}

Status create_candidate_outputs(SecretKeyView scan_key, TweakDataView tweak_data,
                                std::span<const std::uint8_t> spend_pubkeys, std::uint32_t k,
                                std::span<std::uint8_t, TWEAK_SIZE> t_k,
                                std::span<std::uint8_t> candidates) noexcept {
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const Status status = make_candidates(scan_key, tweak_data, spend_pubkeys, k, t_k, candidates);
    if (status != Status::Ok) {
        secure_wipe(t_k);
        secure_wipe(candidates);
        return status;
    }
    return Status::Ok;
}

Status context_init() noexcept {
    if (g_context.ctx != nullptr) {
        return Status::Ok;
    }
    secp256k1_selftest();
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (ctx == nullptr) {
        return Status::Internal;
    }
    if (const Status status = prepare_context(ctx); status != Status::Ok) {
        secp256k1_context_destroy(ctx);
        return status;
    }
    g_context.ctx = ctx;
    return Status::Ok;
}

}  // namespace sp
