#pragma once

#include <cstdint>

namespace sp {

// Every core function that can fail returns one of these. The binding turns
// anything but Ok into a Python exception.
enum class Status : std::uint8_t {
    Ok = 0,
    InvalidLength,
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidLabel,
    // Two points that had to be added cancel each other out.
    PointAtInfinity,
    AddressTooLong,
    // A character outside the Bech32 set, mixed case, or no separator.
    AddressMalformed,
    AddressChecksum,
    // The human-readable part is neither "sp" nor "tsp".
    AddressPrefix,
    AddressVersion,
    AddressPayload,
    // The control block of a taproot script path spend has a size that
    // BIP-341 does not allow.
    InvalidControlBlock,
    // A transaction with no secret key of an eligible input cannot pay to a
    // silent payment address.
    NoInputKeys,
    // More than K_max recipients share one scan key (BIP-352, "Creating
    // outputs").
    RecipientGroupTooLarge,
    // The input keys sum to zero, or a hash or an output key came out as a
    // value that is not valid. The second has negligible probability.
    OutputCreationFailed,
    // A label tweak is zero or not below the group order.
    InvalidLabelTweak,
    // The labels given to a scan are not in ascending order without
    // repetition.
    LabelsNotAscending,
    // k is K_max or more. A recipient does not look further (BIP-352,
    // "Scanning").
    KTooLarge,
    // A secret key does not match the scriptPubKey of the output its input
    // spends, or the script is of a kind BIP-352 does not count.
    SecretKeyMismatch,
    RandomnessUnavailable,
    Internal,
};

}  // namespace sp
