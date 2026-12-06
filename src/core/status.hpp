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
    RandomnessUnavailable,
    Internal,
};

}  // namespace sp
