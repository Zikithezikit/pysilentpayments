// Python bindings. This is the only code that touches Python objects.
//
// Every function copies its arguments into buffers C++ owns, releases the GIL
// for the call into the core and turns a failure into one of the exceptions
// of pysilentpayments._errors. The Python package validates arguments first;
// the checks here are a second line.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

#include <nanobind/nanobind.h>
// The type caster that lets a function return std::optional.
#include <nanobind/stl/optional.h>  // NOLINT(misc-include-cleaner)

#include "core/address.hpp"
#include "core/context.hpp"
#include "core/inputs.hpp"
#include "core/labels.hpp"
#include "core/limits.hpp"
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
        case sp::Status::Ok:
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

template <std::size_t N>
nb::bytes to_bytes(const std::array<std::uint8_t, N>& value) {
    return nb::bytes(value.data(), value.size());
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
                          to_bytes(decoded.scan_pubkey), to_bytes(decoded.spend_pubkey));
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
    return nb::make_tuple(to_bytes(label), nb::bytes(tweak.bytes().data(), sp::TWEAK_SIZE));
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
    return to_bytes(labeled);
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
    return to_bytes(key.key);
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

// Copies the secret keys of a tuple, back to back.
std::span<std::uint8_t> take_secret_keys(std::span<std::uint8_t>& rest, const nb::tuple& keys) {
    const std::span<std::uint8_t> copies = take(rest, keys.size() * sp::SECRET_KEY_SIZE);
    std::size_t offset = 0;
    for (const nb::handle item : keys) {
        if (!nb::isinstance<nb::bytes>(item)) {
            throw nb::type_error("a secret key must be bytes");
        }
        const auto key = nb::borrow<nb::bytes>(item);
        if (key.size() != sp::SECRET_KEY_SIZE) {
            throw_status(sp::Status::InvalidLength);
        }
        std::memcpy(copies.subspan(offset, sp::SECRET_KEY_SIZE).data(), key.data(),
                    sp::SECRET_KEY_SIZE);
        offset += sp::SECRET_KEY_SIZE;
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
        .taproot_keys = take_secret_keys(rest, taproot_keys),
        .plain_keys = take_secret_keys(rest, plain_keys),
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

const char* version() noexcept {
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
}

}  // namespace

NB_MODULE(_native, m) {
    if (sp::context_init() != sp::Status::Ok) {
        throw nb::import_error("pysilentpayments: could not initialize libsecp256k1");
    }

    add_constants(m);
    m.def("version", &version, "Version of the package this module was built from.");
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
    m.def("spends_future_segwit", &spends_future_segwit, "script_pubkey"_a,
          "True if the script is a witness program with a version above 1.");
    m.def("create_outputs", &create_outputs, "smallest_outpoint"_a, "taproot_keys"_a,
          "plain_keys"_a, "recipients"_a,
          "Return the output keys for the recipients, 32 bytes each, back to back.");
}
