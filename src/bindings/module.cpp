// Python bindings. This is the only code that touches Python objects.
//
// Every function copies its arguments into buffers C++ owns, releases the GIL
// for the call into the core and turns a failure into one of the exceptions
// of pysilentpayments._errors. The Python package validates arguments first;
// the checks here are a second line.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <type_traits>
#include <vector>

#include <nanobind/nanobind.h>
// The type caster that lets a function return std::optional.
#include <nanobind/stl/optional.h>  // NOLINT(misc-include-cleaner)

#include "core/address.hpp"
#include "core/context.hpp"
#include "core/inputs.hpp"
#include "core/keys.hpp"
#include "core/labels.hpp"
#include "core/light_client.hpp"
#include "core/limits.hpp"
#include "core/receiver.hpp"
#include "core/secure.hpp"
#include "core/sender.hpp"
#include "core/status.hpp"

namespace nb = nanobind;
using nb::literals::operator""_a;

namespace {

struct Error {
    const char* type;
    const char* message;
};

// The numbers that the messages below spell out.
static_assert(sp::MAX_ADDRESS_LENGTH == 1023);
static_assert(sp::COMPRESSED_PUBKEY_SIZE == 33);
static_assert(sp::K_MAX == 2323);

// Messages name the rule that was broken, never the value that broke it.
Error describe(sp::Status status) noexcept {
    switch (status) {
        case sp::Status::InvalidLength:
            return {.type = "InvalidArgumentError", .message = "an argument has the wrong length"};
        case sp::Status::InvalidSecretKey:
            return {.type = "InvalidKeyError",
                    .message = "secret key is zero or not below the group order"};
        case sp::Status::InvalidPublicKey:
            return {.type = "InvalidKeyError",
                    .message = "public key is not a compressed point on secp256k1"};
        case sp::Status::InvalidLabel:
            return {.type = "InvalidLabelError",
                    .message = "label is not a compressed point on secp256k1"};
        case sp::Status::PointAtInfinity:
            return {.type = "InvalidLabelError", .message = "label cancels the spend public key"};
        case sp::Status::AddressTooLong:
            return {.type = "InvalidAddressError",
                    .message = "address is longer than 1023 characters"};
        case sp::Status::AddressMalformed:
            return {.type = "InvalidAddressError", .message = "address is not a Bech32m string"};
        case sp::Status::AddressChecksum:
            return {.type = "InvalidAddressError",
                    .message = "address has a wrong Bech32m checksum"};
        case sp::Status::AddressPrefix:
            return {.type = "InvalidAddressError",
                    .message = "address prefix is neither 'sp' nor 'tsp'"};
        case sp::Status::AddressVersion:
            return {.type = "InvalidAddressError", .message = "address version 31 is reserved"};
        case sp::Status::AddressPayload:
            return {.type = "InvalidAddressError",
                    .message = "address does not carry two 33-byte public keys"};
        case sp::Status::InvalidControlBlock:
            return {.type = "InvalidInputError",
                    .message = "taproot control block has an invalid size"};
        case sp::Status::NoInputKeys:
            return {.type = "NoEligibleInputsError",
                    .message = "no secret key of an eligible input was given"};
        case sp::Status::RecipientGroupTooLarge:
            return {.type = "RecipientLimitError",
                    .message = "more than 2323 recipients share a scan public key"};
        case sp::Status::OutputCreationFailed:
            return {.type = "OutputCreationError",
                    .message = "the input keys sum to zero, or an output key is not valid"};
        case sp::Status::InvalidLabelTweak:
            return {.type = "InvalidLabelError",
                    .message = "label tweak is zero or not below the group order"};
        case sp::Status::KTooLarge:
            return {.type = "InvalidArgumentError", .message = "k must be below 2323"};
        case sp::Status::SecretKeyMismatch:
            return {.type = "InvalidKeyError",
                    .message = "secret key does not match the scriptPubKey its input spends"};
        case sp::Status::Ok:
        // The Python package sorts the labels before it calls scan_outputs.
        case sp::Status::LabelsNotAscending:
        case sp::Status::RandomnessUnavailable:
        case sp::Status::Internal:
            break;
    }
    return {.type = "InternalError", .message = "internal error; please report it"};
}

[[noreturn]] void throw_status(sp::Status status) {
    const Error error = describe(status);
    const nb::object type = nb::module_::import_("pysilentpayments._errors").attr(error.type);
    // nanobind configures and includes the Python headers; we do not include them again.
    PyErr_SetString(type.ptr(), error.message);  // NOLINT(misc-include-cleaner)
    throw nb::python_error();
}

template <std::size_t N>
std::array<std::uint8_t, N> copy_bytes(const nb::bytes& value) {
    if (value.size() != N) {
        throw_status(sp::Status::InvalidLength);
    }
    std::array<std::uint8_t, N> out{};
    std::memcpy(out.data(), value.data(), N);
    return out;
}

sp::SecretBytes<sp::SECRET_KEY_SIZE> copy_secret_key(const nb::bytes& value) {
    if (value.size() != sp::SECRET_KEY_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    sp::SecretBytes<sp::SECRET_KEY_SIZE> out;
    std::memcpy(out.bytes().data(), value.data(), sp::SECRET_KEY_SIZE);
    return out;
}

nb::bytes create_public_key(const nb::bytes& secret_key) {
    const auto key = copy_secret_key(secret_key);
    std::array<std::uint8_t, sp::COMPRESSED_PUBKEY_SIZE> pubkey{};
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::create_public_key(key.bytes(), pubkey);
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    return nb::bytes(pubkey.data(), pubkey.size());
}

nb::str encode_address(const nb::bytes& scan_pubkey, const nb::bytes& spend_pubkey,
                       const nb::str& hrp) {
    const auto scan = copy_bytes<sp::COMPRESSED_PUBKEY_SIZE>(scan_pubkey);
    const auto spend = copy_bytes<sp::COMPRESSED_PUBKEY_SIZE>(spend_pubkey);
    const bool testnet = hrp.equal(nb::str(sp::HRP_TESTNET.data(), sp::HRP_TESTNET.size()));
    if (!testnet && !hrp.equal(nb::str(sp::HRP_MAINNET.data(), sp::HRP_MAINNET.size()))) {
        throw_status(sp::Status::AddressPrefix);
    }
    std::array<char, sp::V0_ADDRESS_MAX_LENGTH> address{};
    std::size_t length = 0;
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::encode_address(testnet ? sp::HRP_TESTNET : sp::HRP_MAINNET, scan, spend,
                                    address, length);
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    return nb::str(address.data(), length);
}

using DecodedTuple = nb::typed<nb::tuple, nb::str, nb::int_, nb::bytes, nb::bytes>;
using LabelTuple = nb::typed<nb::tuple, nb::bytes, nb::bytes>;
// A tuple of any length: tuple[bytes, ...].
using BytesTuple = nb::typed<nb::tuple, nb::bytes, nb::ellipsis>;

DecodedTuple decode_address(const nb::bytes& address) {
    if (address.size() > sp::MAX_ADDRESS_LENGTH) {
        throw_status(sp::Status::AddressTooLong);
    }
    std::array<char, sp::MAX_ADDRESS_LENGTH> text{};
    const std::size_t length = address.size();
    std::memcpy(text.data(), address.data(), length);
    sp::DecodedAddress decoded;
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::decode_address(std::span<const char>(text).first(length), decoded);
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    return nb::make_tuple(nb::str(decoded.hrp.data(), decoded.hrp.size()), decoded.version,
                          nb::bytes(decoded.scan_pubkey.data(), decoded.scan_pubkey.size()),
                          nb::bytes(decoded.spend_pubkey.data(), decoded.spend_pubkey.size()));
}

LabelTuple create_label(const nb::bytes& scan_key, std::uint32_t m) {
    const auto key = copy_secret_key(scan_key);
    std::array<std::uint8_t, sp::LABEL_SIZE> label{};
    sp::SecretBytes<sp::TWEAK_SIZE> tweak;
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::create_label(key.bytes(), m, label, tweak.bytes());
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    return nb::make_tuple(nb::bytes(label.data(), label.size()),
                          nb::bytes(tweak.bytes().data(), sp::TWEAK_SIZE));
}

nb::bytes create_labeled_spend_pubkey(const nb::bytes& spend_pubkey, const nb::bytes& label) {
    const auto spend = copy_bytes<sp::COMPRESSED_PUBKEY_SIZE>(spend_pubkey);
    const auto label_bytes = copy_bytes<sp::LABEL_SIZE>(label);
    std::array<std::uint8_t, sp::COMPRESSED_PUBKEY_SIZE> labeled{};
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::create_labeled_spend_pubkey(spend, label_bytes, labeled);
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    return nb::bytes(labeled.data(), labeled.size());
}

// Appends a copy of `value` to `buffer` and returns the view of the copy.
// `buffer` must have the capacity already, so that earlier views stay valid.
std::span<const std::uint8_t> append_copy(std::vector<std::uint8_t>& buffer,
                                          const nb::bytes& value) {
    const std::size_t offset = buffer.size();
    if (buffer.capacity() - offset < value.size()) {
        throw_status(sp::Status::Internal);
    }
    const std::span<const std::uint8_t> bytes(static_cast<const std::uint8_t*>(value.data()),
                                              value.size());
    buffer.insert(buffer.end(), bytes.begin(), bytes.end());
    return std::span<const std::uint8_t>(buffer).subspan(offset);
}

std::optional<nb::bytes> extract_input_pubkey(const nb::bytes& script_sig,
                                              const nb::bytes& script_pubkey,
                                              std::size_t witness_items,
                                              const nb::bytes& witness_last,
                                              const nb::bytes& witness_second_last) {
    if (script_sig.size() > sp::MAX_SCRIPT_SIZE || script_pubkey.size() > sp::MAX_SCRIPT_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    if (witness_last.size() > sp::MAX_WITNESS_SIZE ||
        witness_second_last.size() > sp::MAX_WITNESS_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    // The one allocation of this call: the four byte strings, back to back.
    std::vector<std::uint8_t> buffer;
    buffer.reserve(script_sig.size() + script_pubkey.size() + witness_last.size() +
                   witness_second_last.size());
    sp::InputView input;
    input.script_sig = append_copy(buffer, script_sig);
    input.script_pubkey = append_copy(buffer, script_pubkey);
    input.witness_items = witness_items;
    input.witness_last = append_copy(buffer, witness_last);
    input.witness_second_last = append_copy(buffer, witness_second_last);
    sp::InputKey key;
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::extract_input_key(input, key);
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    if (!key.found) {
        return std::nullopt;
    }
    return nb::bytes(key.key.data(), key.key.size());
}

// True if the key is that of a P2TR input, false for the other eligible kinds.
bool match_secret_key(const nb::bytes& script_pubkey, const nb::bytes& secret_key) {
    if (script_pubkey.size() > sp::MAX_SCRIPT_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    std::vector<std::uint8_t> script;
    script.reserve(script_pubkey.size());
    const std::span<const std::uint8_t> script_view = append_copy(script, script_pubkey);
    const auto key = copy_secret_key(secret_key);
    sp::InputKeyKind kind = sp::InputKeyKind::Plain;
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::match_secret_key(script_view, key.bytes(), kind);
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    return kind == sp::InputKeyKind::Taproot;
}

bool spends_future_segwit(const nb::bytes& script_pubkey) {
    if (script_pubkey.size() > sp::MAX_SCRIPT_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    const auto* data = static_cast<const std::uint8_t*>(script_pubkey.data());
    return sp::spends_future_segwit(std::span<const std::uint8_t>(data, script_pubkey.size()));
}

// Working memory that holds secret keys. It is wiped when the call ends, also
// when the call ends with an exception.
class SecretBuffer {
public:
    explicit SecretBuffer(std::size_t size) : bytes_(size) {}
    ~SecretBuffer() { sp::secure_wipe(bytes_); }

    SecretBuffer(const SecretBuffer&) = delete;
    SecretBuffer& operator=(const SecretBuffer&) = delete;
    SecretBuffer(SecretBuffer&&) = delete;
    SecretBuffer& operator=(SecretBuffer&&) = delete;

    [[nodiscard]] std::span<std::uint8_t> bytes() noexcept { return bytes_; }

private:
    std::vector<std::uint8_t> bytes_;
};

// A second copy of the secrets would not be wiped.
static_assert(!std::is_copy_constructible_v<SecretBuffer>);
static_assert(!std::is_move_constructible_v<SecretBuffer>);
// create_outputs takes the two keys of a recipient back to back.
static_assert(sp::RECIPIENT_SIZE == 2 * sp::COMPRESSED_PUBKEY_SIZE);

// Cuts `size` bytes off the front of `rest`.
std::span<std::uint8_t> take(std::span<std::uint8_t>& rest, std::size_t size) {
    if (rest.size() < size) {
        throw_status(sp::Status::Internal);
    }
    const std::span<std::uint8_t> front = rest.first(size);
    rest = rest.subspan(size);
    return front;
}

std::span<std::uint8_t> take_copy(std::span<std::uint8_t>& rest, const nb::bytes& value) {
    const std::span<std::uint8_t> copy = take(rest, value.size());
    std::memcpy(copy.data(), value.data(), value.size());
    return copy;
}

// Copies the items of a tuple of secret keys or tweaks, back to back.
std::span<std::uint8_t> take_secrets(std::span<std::uint8_t>& rest, const nb::tuple& items,
                                     std::size_t item_size) {
    const std::span<std::uint8_t> copies = take(rest, items.size() * item_size);
    std::size_t offset = 0;
    for (const nb::handle item : items) {
        if (!nb::isinstance<nb::bytes>(item)) {
            throw nb::type_error("secret keys and tweaks must be bytes");
        }
        const auto secret = nb::borrow<nb::bytes>(item);
        if (secret.size() != item_size) {
            throw_status(sp::Status::InvalidLength);
        }
        std::memcpy(copies.subspan(offset, item_size).data(), secret.data(), item_size);
        offset += item_size;
    }
    return copies;
}

// `recipients` is the scan and spend public key of each recipient, back to
// back. The result is the output keys in the same form.
nb::bytes create_outputs(const nb::bytes& smallest_outpoint, const BytesTuple& taproot_keys,
                         const BytesTuple& plain_keys, const nb::bytes& recipients) {
    if (smallest_outpoint.size() != sp::OUTPOINT_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    if (recipients.size() % sp::RECIPIENT_SIZE != 0) {
        throw_status(sp::Status::InvalidLength);
    }
    if (taproot_keys.size() > sp::MAX_INPUTS || plain_keys.size() > sp::MAX_INPUTS) {
        throw_status(sp::Status::InvalidLength);
    }
    const std::size_t input_keys = taproot_keys.size() + plain_keys.size();
    const std::size_t recipient_count = recipients.size() / sp::RECIPIENT_SIZE;
    // Zero if there are more keys or recipients than a transaction can have.
    const std::size_t scratch_size = sp::sender_scratch_size(input_keys, recipient_count);
    if (scratch_size == 0) {
        throw_status(sp::Status::InvalidLength);
    }
    const std::size_t outputs_size = recipient_count * sp::XONLY_PUBKEY_SIZE;
    // The one allocation of this call: the copies of the arguments, the
    // outputs and the working memory of the core.
    SecretBuffer buffer(sp::OUTPOINT_SIZE + (input_keys * sp::SECRET_KEY_SIZE) + recipients.size() +
                        outputs_size + scratch_size);
    std::span<std::uint8_t> rest = buffer.bytes();
    const sp::SenderInputs inputs{
        .smallest_outpoint = take_copy(rest, smallest_outpoint).first<sp::OUTPOINT_SIZE>(),
        .taproot_keys = take_secrets(rest, taproot_keys, sp::SECRET_KEY_SIZE),
        .plain_keys = take_secrets(rest, plain_keys, sp::SECRET_KEY_SIZE),
        .recipients = take_copy(rest, recipients),
    };
    const std::span<std::uint8_t> outputs = take(rest, outputs_size);
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::create_outputs(inputs, outputs, rest);
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    return nb::bytes(outputs.data(), outputs.size());
}

// SEC 1: the first byte of a compressed point with an even or an odd Y.
constexpr std::uint8_t EVEN_Y_PREFIX = 0x02;
constexpr std::uint8_t ODD_Y_PREFIX = 0x03;

// (output, tweak, label): the label is None for an output found without one.
using FoundList =
    nb::typed<nb::list, nb::typed<nb::tuple, nb::bytes, nb::bytes, std::optional<nb::bytes>>>;

// The binding reads the three parts of a found output at these offsets.
static_assert(sp::FOUND_OUTPUT_SIZE == sp::XONLY_PUBKEY_SIZE + sp::TWEAK_SIZE + sp::LABEL_SIZE);

FoundList found_to_list(std::span<const std::uint8_t> found, std::size_t count) {
    if (found.size() < count * sp::FOUND_OUTPUT_SIZE) {
        throw_status(sp::Status::Internal);
    }
    nb::list result;
    for (std::size_t i = 0; i < count; ++i) {
        const auto item = found.subspan(i * sp::FOUND_OUTPUT_SIZE, sp::FOUND_OUTPUT_SIZE);
        const auto output = item.first(sp::XONLY_PUBKEY_SIZE);
        const auto tweak = item.subspan(sp::XONLY_PUBKEY_SIZE, sp::TWEAK_SIZE);
        const auto label = item.last(sp::LABEL_SIZE);
        // A label is a compressed point; the core writes zeros when there is
        // none.
        const bool has_label = label.front() == EVEN_Y_PREFIX || label.front() == ODD_Y_PREFIX;
        if (!has_label &&
            !std::ranges::all_of(label, [](std::uint8_t byte) { return byte == 0; })) {
            throw_status(sp::Status::Internal);
        }
        nb::object label_or_none = nb::none();
        if (has_label) {
            label_or_none = nb::bytes(label.data(), label.size());
        }
        result.append(nb::make_tuple(nb::bytes(output.data(), output.size()),
                                     nb::bytes(tweak.data(), tweak.size()), label_or_none));
    }
    return result;
}

// The lists are items of a fixed size, back to back. `labels` is in ascending
// order and `label_tweaks` has the tweak of each label at the same position.
FoundList scan_outputs(const nb::bytes& smallest_outpoint, const nb::bytes& input_pubkeys,
                       const nb::bytes& outputs, const nb::bytes& scan_key,
                       const nb::bytes& spend_pubkey, const nb::bytes& labels,
                       const BytesTuple& label_tweaks) {
    if (smallest_outpoint.size() != sp::OUTPOINT_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    if (scan_key.size() != sp::SECRET_KEY_SIZE ||
        spend_pubkey.size() != sp::COMPRESSED_PUBKEY_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    if (input_pubkeys.size() % sp::COMPRESSED_PUBKEY_SIZE != 0) {
        throw_status(sp::Status::InvalidLength);
    }
    if (outputs.size() % sp::XONLY_PUBKEY_SIZE != 0 || labels.size() % sp::LABEL_SIZE != 0) {
        throw_status(sp::Status::InvalidLength);
    }
    if (labels.size() > sp::MAX_LABELS * sp::LABEL_SIZE ||
        label_tweaks.size() != labels.size() / sp::LABEL_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    const std::size_t output_count = outputs.size() / sp::XONLY_PUBKEY_SIZE;
    // Zero if there are more keys or outputs than a transaction can have.
    const std::size_t scratch_size =
        sp::scan_scratch_size(input_pubkeys.size() / sp::COMPRESSED_PUBKEY_SIZE, output_count);
    if (scratch_size == 0) {
        throw_status(sp::Status::InvalidLength);
    }
    const std::size_t found_size = sp::max_found_outputs(output_count) * sp::FOUND_OUTPUT_SIZE;
    // The one allocation of this call: the copies of the arguments, the found
    // outputs and the working memory of the core.
    SecretBuffer buffer(sp::OUTPOINT_SIZE + input_pubkeys.size() + outputs.size() +
                        sp::SECRET_KEY_SIZE + sp::COMPRESSED_PUBKEY_SIZE + labels.size() +
                        (label_tweaks.size() * sp::TWEAK_SIZE) + found_size + scratch_size);
    std::span<std::uint8_t> rest = buffer.bytes();
    const sp::ScanInputs inputs{
        .smallest_outpoint = take_copy(rest, smallest_outpoint).first<sp::OUTPOINT_SIZE>(),
        .input_pubkeys = take_copy(rest, input_pubkeys),
        .outputs = take_copy(rest, outputs),
        .scan_key = take_copy(rest, scan_key).first<sp::SECRET_KEY_SIZE>(),
        .spend_pubkey = take_copy(rest, spend_pubkey).first<sp::COMPRESSED_PUBKEY_SIZE>(),
        .labels = take_copy(rest, labels),
        .label_tweaks = take_secrets(rest, label_tweaks, sp::TWEAK_SIZE),
    };
    const std::span<std::uint8_t> found = take(rest, found_size);
    std::size_t found_count = 0;
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::scan_outputs(inputs, found, found_count, rest);
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    return found_to_list(found, found_count);
}

// The tweak data of a transaction, or None if it is not a silent payment.
std::optional<nb::bytes> create_tweak_data(const nb::bytes& smallest_outpoint,
                                           const nb::bytes& input_pubkeys) {
    if (smallest_outpoint.size() != sp::OUTPOINT_SIZE ||
        input_pubkeys.size() % sp::COMPRESSED_PUBKEY_SIZE != 0) {
        throw_status(sp::Status::InvalidLength);
    }
    // Zero if there are more keys than a transaction can have.
    const std::size_t scratch_size =
        sp::tweak_data_scratch_size(input_pubkeys.size() / sp::COMPRESSED_PUBKEY_SIZE);
    if (scratch_size == 0) {
        throw_status(sp::Status::InvalidLength);
    }
    std::vector<std::uint8_t> buffer(sp::OUTPOINT_SIZE + input_pubkeys.size() +
                                     sp::TWEAK_DATA_SIZE + scratch_size);
    std::span<std::uint8_t> rest = buffer;
    const auto outpoint = take_copy(rest, smallest_outpoint).first<sp::OUTPOINT_SIZE>();
    const auto pubkeys = take_copy(rest, input_pubkeys);
    const auto tweak_data = take(rest, sp::TWEAK_DATA_SIZE).first<sp::TWEAK_DATA_SIZE>();
    bool found = false;
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::create_tweak_data(outpoint, pubkeys, tweak_data, found, rest);
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    if (!found) {
        return std::nullopt;
    }
    return nb::bytes(tweak_data.data(), tweak_data.size());
}

using CandidatesTuple = nb::typed<nb::tuple, nb::bytes, nb::bytes>;

// (t_k, the candidate output keys back to back).
CandidatesTuple create_candidate_outputs(const nb::bytes& scan_key, const nb::bytes& tweak_data,
                                         const nb::bytes& spend_pubkeys, std::uint32_t k) {
    if (scan_key.size() != sp::SECRET_KEY_SIZE || tweak_data.size() != sp::TWEAK_DATA_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    if (spend_pubkeys.size() % sp::COMPRESSED_PUBKEY_SIZE != 0 ||
        spend_pubkeys.size() > sp::MAX_SPEND_PUBKEYS * sp::COMPRESSED_PUBKEY_SIZE) {
        throw_status(sp::Status::InvalidLength);
    }
    const std::size_t candidates_size =
        spend_pubkeys.size() / sp::COMPRESSED_PUBKEY_SIZE * sp::XONLY_PUBKEY_SIZE;
    // The one allocation of this call; it holds the scan key and t_k.
    SecretBuffer buffer(sp::SECRET_KEY_SIZE + sp::TWEAK_DATA_SIZE + spend_pubkeys.size() +
                        sp::TWEAK_SIZE + candidates_size);
    std::span<std::uint8_t> rest = buffer.bytes();
    const auto scan = take_copy(rest, scan_key).first<sp::SECRET_KEY_SIZE>();
    const auto tweak = take_copy(rest, tweak_data).first<sp::TWEAK_DATA_SIZE>();
    const auto spend = take_copy(rest, spend_pubkeys);
    const auto t_k = take(rest, sp::TWEAK_SIZE).first<sp::TWEAK_SIZE>();
    const auto candidates = take(rest, candidates_size);
    sp::Status status = sp::Status::Internal;
    {
        const nb::gil_scoped_release release;
        status = sp::create_candidate_outputs(scan, tweak, spend, k, t_k, candidates);
    }
    if (status != sp::Status::Ok) {
        throw_status(status);
    }
    return nb::make_tuple(nb::bytes(t_k.data(), t_k.size()),
                          nb::bytes(candidates.data(), candidates.size()));
}

const char* version() noexcept {
    static_assert(sizeof(PYSP_VERSION) > 1, "the build sets the version");
    return PYSP_VERSION;
}

void add_constants(nb::module_& m) {
    m.attr("K_MAX") = sp::K_MAX;
    m.attr("SECRET_KEY_SIZE") = sp::SECRET_KEY_SIZE;
    m.attr("PUBLIC_KEY_SIZE") = sp::COMPRESSED_PUBKEY_SIZE;
    m.attr("LABEL_SIZE") = sp::LABEL_SIZE;
    m.attr("TWEAK_SIZE") = sp::TWEAK_SIZE;
    m.attr("MAX_ADDRESS_LENGTH") = sp::MAX_ADDRESS_LENGTH;
    m.attr("MAX_SCRIPT_SIZE") = sp::MAX_SCRIPT_SIZE;
    m.attr("MAX_WITNESS_SIZE") = sp::MAX_WITNESS_SIZE;
    m.attr("OUTPOINT_SIZE") = sp::OUTPOINT_SIZE;
    m.attr("XONLY_PUBKEY_SIZE") = sp::XONLY_PUBKEY_SIZE;
    m.attr("MAX_INPUTS") = sp::MAX_INPUTS;
    m.attr("MAX_RECIPIENTS") = sp::MAX_RECIPIENTS;
    m.attr("MAX_TAPROOT_OUTPUTS") = sp::MAX_TAPROOT_OUTPUTS;
    m.attr("MAX_OUTPUTS") = sp::MAX_OUTPUTS;
    m.attr("MAX_LABELS") = sp::MAX_LABELS;
    m.attr("TWEAK_DATA_SIZE") = sp::TWEAK_DATA_SIZE;
    m.attr("MAX_SPEND_PUBKEYS") = sp::MAX_SPEND_PUBKEYS;
}

}  // namespace

NB_MODULE(_native, m) {
    if (sp::context_init() != sp::Status::Ok) {
        throw nb::import_error("pysilentpayments: could not initialize libsecp256k1");
    }

    add_constants(m);
    m.def("version", &version, "Version of the package this module was built from.");
    m.def("create_public_key", &create_public_key, "secret_key"_a,
          "Return the compressed public key of a secret key.");
    m.def("encode_address", &encode_address, "scan_pubkey"_a, "spend_pubkey"_a, "hrp"_a,
          "Encode a version 0 silent payment address.");
    m.def("decode_address", &decode_address, "address"_a,
          "Decode an address into (hrp, version, scan_pubkey, spend_pubkey).");
    m.def("create_label", &create_label, "scan_key"_a, "m"_a,
          "Return (label, label_tweak) for the scan key and the integer m.");
    m.def("create_labeled_spend_pubkey", &create_labeled_spend_pubkey, "spend_pubkey"_a, "label"_a,
          "Add a label to the spend public key.");
    m.def("extract_input_pubkey", &extract_input_pubkey, "script_sig"_a, "script_pubkey"_a,
          "witness_items"_a, "witness_last"_a, "witness_second_last"_a,
          "Return the public key an input adds to the shared secret, or None.");
    m.def("match_secret_key", &match_secret_key, "script_pubkey"_a, "secret_key"_a,
          "Check that a secret key signs for a scriptPubKey; True if it is P2TR.");
    m.def("spends_future_segwit", &spends_future_segwit, "script_pubkey"_a,
          "True if the script is a witness program with a version above 1.");
    m.def("create_outputs", &create_outputs, "smallest_outpoint"_a, "taproot_keys"_a,
          "plain_keys"_a, "recipients"_a,
          "Return the output keys for the recipients, 32 bytes each, back to back.");
    m.def("scan_outputs", &scan_outputs, "smallest_outpoint"_a, "input_pubkeys"_a, "outputs"_a,
          "scan_key"_a, "spend_pubkey"_a, "labels"_a, "label_tweaks"_a,
          "Return (output, tweak, label) for each output that belongs to the recipient.");
    m.def("create_tweak_data", &create_tweak_data, "smallest_outpoint"_a, "input_pubkeys"_a,
          "Return input_hash * A, or None for a transaction that is not a silent payment.");
    m.def("create_candidate_outputs", &create_candidate_outputs, "scan_key"_a, "tweak_data"_a,
          "spend_pubkeys"_a, "k"_a,
          "Return (t_k, the output keys B + t_k * G for the spend public keys, back to back).");
}
