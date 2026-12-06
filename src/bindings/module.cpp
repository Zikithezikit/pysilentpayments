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
#include <span>

#include <nanobind/nanobind.h>

#include "core/address.hpp"
#include "core/context.hpp"
#include "core/labels.hpp"
#include "core/limits.hpp"
#include "core/secure.hpp"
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
}
