#include <array>
#include <cstdint>

#include <doctest/doctest.h>

#include "core/hash160.hpp"
#include "core/limits.hpp"

#include "support.hpp"

namespace {

using Hash = std::array<std::uint8_t, sp::HASH160_SIZE>;

Hash hash_of(const test::PublicKey& key) {
    Hash hash{};
    sp::hash160(key, hash);
    return hash;
}

}  // namespace

// The keys and hashes of the two P2PKH inputs in the first case of the
// BIP-352 test vectors: the key in the scriptSig, the hash in the scriptPubKey.
TEST_CASE("hash160 matches the P2PKH inputs of the BIP-352 vectors") {
    CHECK(hash_of(test::from_hex<sp::COMPRESSED_PUBKEY_SIZE>(
              "025a1e61f898173040e20616d43e9f496fba90338a39faa1ed98fcbaeee4dd9be5")) ==
          test::from_hex<sp::HASH160_SIZE>("19c2f3ae0ca3b642bd3e49598b8da89f50c14161"));
    CHECK(hash_of(test::from_hex<sp::COMPRESSED_PUBKEY_SIZE>(
              "03bd85685d03d111699b15d046319febe77f8de5286e9e512703cdee1bf3be3792")) ==
          test::from_hex<sp::HASH160_SIZE>("d9317c66f54ff0a152ec50b1d19c25be50c8e159"));
}

// The P2SH-P2WPKH input of "Skip invalid P2SH inputs" in the BIP-352 test
// vectors: the redeem script in the scriptSig, the hash in the scriptPubKey.
TEST_CASE("hash160 matches a P2SH-P2WPKH input of the BIP-352 vectors") {
    Hash hash{};
    sp::hash160(
        test::from_hex<sp::P2WPKH_SCRIPT_SIZE>("001419c2f3ae0ca3b642bd3e49598b8da89f50c14161"),
        hash);
    CHECK(hash == test::from_hex<sp::HASH160_SIZE>("8629db5007d5fcfbdbb466637af09daf91259693"));
}

TEST_CASE("hash160 depends on every byte of the key") {
    test::PublicKey key = test::valid_point(1);
    const Hash original = hash_of(key);
    for (std::uint8_t& byte : key) {
        byte ^= 0x01;
        CHECK(hash_of(key) != original);
        byte ^= 0x01;
    }
    CHECK(hash_of(key) == original);
}
