#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>

#include "core/hash160.hpp"
#include "core/inputs.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

#include "support.hpp"

namespace {

using Bytes = std::vector<std::uint8_t>;

constexpr std::size_t XONLY_SIZE = 32;
constexpr std::uint8_t ANNEX_TAG = 0x50;
constexpr std::uint8_t LEAF_VERSION = 0xc0;
constexpr std::size_t CONTROL_BASE_SIZE = 33;
constexpr std::size_t CONTROL_NODE_SIZE = 32;
constexpr std::size_t CONTROL_MAX_NODES = 128;
// BIP-341: the x coordinate of the point H.
constexpr const char* NUMS_H = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

Bytes concat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const Bytes& part : parts) {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

Bytes bytes_of(const test::PublicKey& key) {
    return {key.begin(), key.end()};
}

Bytes xonly(const test::PublicKey& key) {
    return {key.begin() + 1, key.end()};
}

Bytes hash_of(const test::PublicKey& key) {
    std::array<std::uint8_t, sp::HASH160_SIZE> hash{};
    sp::hash160(key, hash);
    return {hash.begin(), hash.end()};
}

Bytes hash_of_script(const Bytes& script) {
    REQUIRE(script.size() == sp::P2WPKH_SCRIPT_SIZE);
    std::array<std::uint8_t, sp::P2WPKH_SCRIPT_SIZE> fixed{};
    std::ranges::copy(script, fixed.begin());
    std::array<std::uint8_t, sp::HASH160_SIZE> hash{};
    sp::hash160(fixed, hash);
    return {hash.begin(), hash.end()};
}

Bytes p2pkh(const Bytes& hash) {
    return concat({{0x76, 0xa9, 0x14}, hash, {0x88, 0xac}});
}

Bytes p2sh(const Bytes& hash) {
    return concat({{0xa9, 0x14}, hash, {0x87}});
}

Bytes p2wpkh(const Bytes& hash) {
    return concat({{0x00, 0x14}, hash});
}

Bytes p2tr(const Bytes& x) {
    return concat({{0x51, 0x20}, x});
}

// A push of at most 75 bytes: the length, then the data.
Bytes push(const Bytes& data) {
    return concat({{static_cast<std::uint8_t>(data.size())}, data});
}

Bytes control_block(const Bytes& internal_key, std::size_t nodes) {
    return concat({{LEAF_VERSION}, internal_key, Bytes(nodes * CONTROL_NODE_SIZE, 0xab)});
}

struct Input {
    Bytes script_sig;
    Bytes script_pubkey;
    std::vector<Bytes> witness;
};

struct Result {
    sp::Status status = sp::Status::Internal;
    sp::InputKey key;
};

Result extract(const Input& input) {
    sp::InputView view;
    view.script_sig = input.script_sig;
    view.script_pubkey = input.script_pubkey;
    view.witness_items = input.witness.size();
    if (!input.witness.empty()) {
        view.witness_last = input.witness.back();
    }
    if (input.witness.size() > 1) {
        view.witness_second_last = input.witness.at(input.witness.size() - 2);
    }
    Result result;
    result.status = sp::extract_input_key(view, result.key);
    return result;
}

void check_found(const Input& input, const test::PublicKey& expected) {
    const Result result = extract(input);
    REQUIRE(result.status == sp::Status::Ok);
    CHECK(result.key.found);
    CHECK(result.key.key == expected);
}

void check_not_counted(const Input& input) {
    const Result result = extract(input);
    REQUIRE(result.status == sp::Status::Ok);
    CHECK_FALSE(result.key.found);
    CHECK(result.key.key == test::PublicKey{});
}

test::PublicKey even(test::PublicKey key) {
    key.front() = 0x02;
    return key;
}

const Bytes SIGNATURE(71, 0x30);
const Bytes NOT_ON_CURVE_X(XONLY_SIZE, 0x00);

}  // namespace

TEST_CASE("P2PKH: the key is the last 33 bytes that hash to the scriptPubKey") {
    const test::PublicKey key = test::valid_point(1);
    const test::PublicKey other = test::valid_point(2);
    const Bytes script_pubkey = p2pkh(hash_of(key));

    SUBCASE("standard scriptSig") {
        check_found({concat({push(SIGNATURE), push(bytes_of(key))}), script_pubkey, {}}, key);
    }
    SUBCASE("the scriptSig is the key alone") {
        check_found({bytes_of(key), script_pubkey, {}}, key);
    }
    SUBCASE("data after the key") {
        check_found({concat({push(bytes_of(key)), push(SIGNATURE), {0x75}}), script_pubkey, {}},
                    key);
    }
    SUBCASE("another key pushed after the right one") {
        check_found({concat({push(bytes_of(key)), push(bytes_of(other))}), script_pubkey, {}}, key);
    }
    SUBCASE("only another key") {
        check_not_counted({concat({push(SIGNATURE), push(bytes_of(other))}), script_pubkey, {}});
    }
    SUBCASE("scriptSig shorter than a key") {
        check_not_counted({Bytes(key.begin(), key.end() - 1), script_pubkey, {}});
        check_not_counted({{}, script_pubkey, {}});
    }
    SUBCASE("a witness is ignored") {
        check_not_counted({{}, script_pubkey, {SIGNATURE, bytes_of(key)}});
    }
}

TEST_CASE("P2PKH: a hash that matches bytes which are not a point does not count") {
    test::PublicKey not_a_point{};
    not_a_point.front() = 0x02;
    check_not_counted({push(bytes_of(not_a_point)), p2pkh(hash_of(not_a_point)), {}});

    // The prefix of an uncompressed key: never hashed, never a key.
    test::PublicKey wrong_prefix = test::valid_point(1);
    wrong_prefix.front() = 0x04;
    check_not_counted({push(bytes_of(wrong_prefix)), p2pkh(hash_of(wrong_prefix)), {}});
}

TEST_CASE("P2WPKH: the key is the last witness item") {
    const test::PublicKey key = test::valid_point(3);
    const Bytes script_pubkey = p2wpkh(hash_of(key));

    check_found({{}, script_pubkey, {SIGNATURE, bytes_of(key)}}, key);
    check_found({{}, script_pubkey, {bytes_of(key)}}, key);
    check_not_counted({{}, script_pubkey, {}});
    check_not_counted({{}, script_pubkey, {bytes_of(key), SIGNATURE}});

    SUBCASE("an uncompressed key does not count") {
        Bytes uncompressed(65, 0x11);
        uncompressed.front() = 0x04;
        check_not_counted({{}, script_pubkey, {SIGNATURE, uncompressed}});
    }
    SUBCASE("33 bytes that are not a point do not count") {
        Bytes not_a_point(sp::COMPRESSED_PUBKEY_SIZE, 0x00);
        not_a_point.front() = 0x02;
        check_not_counted({{}, script_pubkey, {SIGNATURE, not_a_point}});
    }
}

TEST_CASE("P2SH-P2WPKH: the scriptSig must be the push of a P2WPKH script") {
    const test::PublicKey key = test::valid_point(4);
    const Bytes redeem_script = p2wpkh(hash_of(key));
    const Bytes script_pubkey = p2sh(Bytes(sp::HASH160_SIZE, 0x22));
    const std::vector<Bytes> witness = {SIGNATURE, bytes_of(key)};

    check_found({push(redeem_script), script_pubkey, witness}, key);

    SUBCASE("another script in the scriptSig") {
        check_not_counted({push(Bytes(22, 0x51)), script_pubkey, witness});
        check_not_counted({push(p2pkh(hash_of(key))), script_pubkey, witness});
        check_not_counted({{}, script_pubkey, witness});
    }
    SUBCASE("the P2WPKH script without its push") {
        check_not_counted({redeem_script, script_pubkey, witness});
        check_not_counted({concat({{0x51}, redeem_script}), script_pubkey, witness});
    }
    SUBCASE("no witness") {
        check_not_counted({push(redeem_script), script_pubkey, {}});
    }
}

TEST_CASE("P2TR: the key is the output key") {
    const test::PublicKey key = test::valid_point(5);
    const test::PublicKey internal = test::valid_point(6);
    const Bytes script_pubkey = p2tr(xonly(key));
    const Bytes signature(64, 0x33);
    const Bytes script = {0x51};
    const Bytes annex = {ANNEX_TAG, 0x01, 0x02};

    SUBCASE("key path") {
        check_found({{}, script_pubkey, {signature}}, even(key));
    }
    SUBCASE("key path with annex") {
        check_found({{}, script_pubkey, {signature, annex}}, even(key));
    }
    SUBCASE("a single item that looks like an annex is the signature") {
        check_found({{}, script_pubkey, {annex}}, even(key));
    }
    SUBCASE("script path") {
        check_found({{}, script_pubkey, {script, control_block(xonly(internal), 0)}}, even(key));
        check_found({{}, script_pubkey, {script, control_block(xonly(internal), 1)}}, even(key));
        check_found(
            {{}, script_pubkey, {script, control_block(xonly(internal), CONTROL_MAX_NODES)}},
            even(key));
    }
    SUBCASE("script path with annex") {
        check_found({{}, script_pubkey, {script, control_block(xonly(internal), 2), annex}},
                    even(key));
    }
    SUBCASE("no witness") {
        check_not_counted({{}, script_pubkey, {}});
    }
    SUBCASE("an output key that is not on the curve") {
        check_not_counted({{}, p2tr(NOT_ON_CURVE_X), {signature}});
    }
}

TEST_CASE("P2TR: a script path spend with the internal key H does not count") {
    const test::PublicKey key = test::valid_point(7);
    const Bytes script_pubkey = p2tr(xonly(key));
    const Bytes script = {0x51};
    const auto h = test::from_hex<XONLY_SIZE>(NUMS_H);
    const Bytes nums(h.begin(), h.end());

    check_not_counted({{}, script_pubkey, {script, control_block(nums, 0)}});
    check_not_counted({{}, script_pubkey, {script, control_block(nums, 3)}});
    check_not_counted({{}, script_pubkey, {script, control_block(nums, 1), {ANNEX_TAG}}});

    SUBCASE("H as the signature of a key path spend is not a control block") {
        check_found({{}, script_pubkey, {control_block(nums, 0)}}, even(key));
        check_found({{}, script_pubkey, {control_block(nums, 0), {ANNEX_TAG}}}, even(key));
    }
    SUBCASE("one changed byte of H") {
        Bytes almost = nums;
        almost.back() ^= 0x01;
        check_found({{}, script_pubkey, {script, control_block(almost, 0)}}, even(key));
    }
}

TEST_CASE("P2TR: a control block of an impossible size is an error") {
    const test::PublicKey key = test::valid_point(8);
    const Bytes script_pubkey = p2tr(xonly(key));
    const Bytes script = {0x51};
    Bytes block = control_block(xonly(key), 1);

    const auto status_for = [&](const Bytes& control) {
        return extract({{}, script_pubkey, {script, control}}).status;
    };
    CHECK(status_for(block) == sp::Status::Ok);
    block.push_back(0x00);
    CHECK(status_for(block) == sp::Status::InvalidControlBlock);
    CHECK(status_for(Bytes(CONTROL_BASE_SIZE - 1, 0xc0)) == sp::Status::InvalidControlBlock);
    CHECK(status_for({}) == sp::Status::InvalidControlBlock);
    CHECK(status_for(control_block(xonly(key), CONTROL_MAX_NODES + 1)) ==
          sp::Status::InvalidControlBlock);

    const Result result = extract({{}, script_pubkey, {script, {}}});
    CHECK_FALSE(result.key.found);
}

TEST_CASE("other scripts do not count") {
    const test::PublicKey key = test::valid_point(9);
    const std::vector<Bytes> witness = {SIGNATURE, bytes_of(key)};
    const Bytes script_sig = concat({push(SIGNATURE), push(bytes_of(key))});

    check_not_counted({script_sig, {}, witness});
    // P2PK
    check_not_counted({script_sig, concat({push(bytes_of(key)), {0xac}}), witness});
    // P2WSH
    check_not_counted({script_sig, concat({{0x00, 0x20}, Bytes(32, 0x44)}), witness});
    // SegWit version 2
    check_not_counted({script_sig, concat({{0x52, 0x20}, xonly(key)}), witness});

    SUBCASE("a template with one more byte") {
        const Bytes hash = hash_of(key);
        for (Bytes script : {p2pkh(hash), p2sh(hash), p2wpkh(hash), p2tr(xonly(key))}) {
            script.push_back(0x00);
            check_not_counted({script_sig, script, witness});
        }
    }
}

TEST_CASE("each opcode of a template is checked") {
    const test::PublicKey key = test::valid_point(10);
    const Bytes hash = hash_of(key);
    const std::vector<Bytes> witness = {SIGNATURE, bytes_of(key)};

    struct Template {
        Input input;
        std::vector<std::size_t> opcodes;
    };
    const std::vector<Template> templates = {
        {{push(bytes_of(key)), p2pkh(hash), {}}, {0, 1, 2, 23, 24}},
        {{push(p2wpkh(hash)), p2sh(hash), witness}, {0, 1, 22}},
        {{{}, p2wpkh(hash), witness}, {0, 1}},
        {{{}, p2tr(xonly(key)), witness}, {0, 1}},
    };
    for (const Template& entry : templates) {
        REQUIRE(extract(entry.input).key.found);
        for (const std::size_t index : entry.opcodes) {
            Input changed = entry.input;
            changed.script_pubkey.at(index) ^= 0x01;
            check_not_counted(changed);
        }
    }
}

TEST_CASE("sizes above the limits are refused") {
    const Bytes script_pubkey = p2wpkh(Bytes(sp::HASH160_SIZE, 0x55));
    const Bytes too_long(sp::MAX_SCRIPT_SIZE + 1, 0x00);
    const Bytes longest(sp::MAX_SCRIPT_SIZE, 0x00);

    CHECK(extract({longest, script_pubkey, {}}).status == sp::Status::Ok);
    CHECK(extract({longest, longest, {}}).status == sp::Status::Ok);
    CHECK(extract({too_long, script_pubkey, {}}).status == sp::Status::InvalidLength);
    CHECK(extract({{}, too_long, {}}).status == sp::Status::InvalidLength);

    const Bytes huge(sp::MAX_WITNESS_SIZE + 1, 0x00);
    CHECK(extract({{}, script_pubkey, {huge}}).status == sp::Status::InvalidLength);
    CHECK(extract({{}, script_pubkey, {huge, {}}}).status == sp::Status::InvalidLength);

    sp::InputView view;
    view.script_pubkey = script_pubkey;
    view.witness_items = sp::MAX_WITNESS_SIZE + 1;
    sp::InputKey key;
    CHECK(sp::extract_input_key(view, key) == sp::Status::InvalidLength);
}

TEST_CASE("a P2PKH scriptSig of the largest size full of key prefixes is scanned") {
    const test::PublicKey key = test::valid_point(11);
    Bytes script_sig(sp::MAX_SCRIPT_SIZE, 0x02);
    std::copy(key.begin(), key.end(), script_sig.begin());
    check_found({script_sig, p2pkh(hash_of(key)), {}}, key);
}

namespace {

sp::Status match(const Bytes& script_pubkey, const test::SecretKey& secret_key,
                 sp::InputKeyKind& kind) {
    return sp::match_secret_key(script_pubkey, secret_key, kind);
}

sp::Status match(const Bytes& script_pubkey, const test::SecretKey& secret_key) {
    sp::InputKeyKind kind = sp::InputKeyKind::Plain;
    return match(script_pubkey, secret_key, kind);
}

Bytes script_of(std::string_view hex) {
    Bytes script(hex.size() / 2);
    for (std::size_t i = 0; i < script.size(); ++i) {
        script.at(i) = test::from_hex<1>(hex.substr(2 * i, 2)).front();
    }
    return script;
}

// The key of the first input of "Simple send: two inputs".
test::SecretKey vector_key() {
    return test::from_hex<sp::SECRET_KEY_SIZE>(
        "eadc78165ff1f8ea94ad7cfdc54990738a4c53f6e0507b42154201b8e5dff3b1");
}

}  // namespace

// Inputs of the sending cases of the BIP-352 test vectors, each with the
// secret key the vectors give for it.
TEST_CASE("match_secret_key accepts the eligible inputs of the BIP-352 vectors") {
    struct Case {
        const char* script_pubkey;
        const char* secret_key;
        sp::InputKeyKind kind;
    };
    const std::vector<Case> cases = {
        // "Simple send: two inputs"
        {"76a91419c2f3ae0ca3b642bd3e49598b8da89f50c1416188ac",
         "eadc78165ff1f8ea94ad7cfdc54990738a4c53f6e0507b42154201b8e5dff3b1",
         sp::InputKeyKind::Plain},
        // "Skip invalid P2SH inputs"
        {"a9148629db5007d5fcfbdbb466637af09daf9125969387",
         "eadc78165ff1f8ea94ad7cfdc54990738a4c53f6e0507b42154201b8e5dff3b1",
         sp::InputKeyKind::Plain},
        // "Input keys sum up to zero / point at infinity"
        {"00149d9e24f9fab4e35bf1a6df4b46cb533296ac0792",
         "a6df6a0bb448992a301df4258e06a89fe7cf7146f59ac3bd5ff26083acb22ceb",
         sp::InputKeyKind::Plain},
        // "Single recipient: taproot only with mixed even/odd y-values", one
        // key of each parity.
        {"51205a1e61f898173040e20616d43e9f496fba90338a39faa1ed98fcbaeee4dd9be5",
         "eadc78165ff1f8ea94ad7cfdc54990738a4c53f6e0507b42154201b8e5dff3b1",
         sp::InputKeyKind::Taproot},
        {"51208c8d23d4764feffcd5e72e380802540fa0f88e3d62ad5e0b47955f74d7b283c4",
         "1d37787c2b7116ee983e9f9c13269df29091b391c04db94239e0d2bc2182c3bf",
         sp::InputKeyKind::Taproot},
    };
    for (const Case& entry : cases) {
        CAPTURE(entry.script_pubkey);
        const Bytes script = script_of(entry.script_pubkey);
        const auto key = test::from_hex<sp::SECRET_KEY_SIZE>(entry.secret_key);
        sp::InputKeyKind kind = entry.kind == sp::InputKeyKind::Plain ? sp::InputKeyKind::Taproot
                                                                      : sp::InputKeyKind::Plain;
        REQUIRE(match(script, key, kind) == sp::Status::Ok);
        CHECK(kind == entry.kind);
        // The last byte of the hash or of the x-only key.
        Bytes changed = script;
        changed.at(script.size() - (script.front() == 0xa9 || script.front() == 0x76 ? 3 : 1)) ^=
            0x01;
        CHECK(match(changed, key) == sp::Status::SecretKeyMismatch);
    }
}

TEST_CASE("match_secret_key refuses the inputs of the BIP-352 vectors that do not count") {
    // "P2PKH and P2WPKH Uncompressed Keys are skipped": the hash of an
    // uncompressed key.
    CHECK(match(script_of("00140423f731a07491364e8dce98b7c00bda63336950"),
                test::from_hex<sp::SECRET_KEY_SIZE>(
                    "72b8ae09175ca7977f04993e651d88681ed932dfb92c5158cdf0161dd23fda6e")) ==
          sp::Status::SecretKeyMismatch);
    // "Skip invalid P2SH inputs": a P2SH script that is not P2WPKH.
    CHECK(match(script_of("a9141044ddc6cea09e4ac40fbec2ba34ad62de6db25b87"), vector_key()) ==
          sp::Status::SecretKeyMismatch);
}

TEST_CASE("match_secret_key refuses another key and other scripts") {
    test::PublicKey own{};
    REQUIRE(sp::create_public_key(vector_key(), own) == sp::Status::Ok);
    const test::PublicKey other = test::valid_point(12);

    for (const test::PublicKey& key : {own, other}) {
        const Bytes hash = hash_of(key);
        const sp::Status expected = key == own ? sp::Status::Ok : sp::Status::SecretKeyMismatch;
        CHECK(match(p2pkh(hash), vector_key()) == expected);
        CHECK(match(p2wpkh(hash), vector_key()) == expected);
        CHECK(match(p2sh(hash_of_script(p2wpkh(hash))), vector_key()) == expected);
        CHECK(match(p2tr(xonly(key)), vector_key()) == expected);
        // The key hash itself in a P2SH script, without the P2WPKH script.
        CHECK(match(p2sh(hash), vector_key()) == sp::Status::SecretKeyMismatch);
        // P2PK, P2WSH, SegWit version 2 and a template with one more byte.
        CHECK(match(concat({push(bytes_of(key)), {0xac}}), vector_key()) ==
              sp::Status::SecretKeyMismatch);
        CHECK(match(concat({{0x00, 0x20}, Bytes(32, 0x44)}), vector_key()) ==
              sp::Status::SecretKeyMismatch);
        CHECK(match(concat({{0x52, 0x20}, xonly(key)}), vector_key()) ==
              sp::Status::SecretKeyMismatch);
        CHECK(match(concat({p2wpkh(hash), {0x00}}), vector_key()) == sp::Status::SecretKeyMismatch);
    }
    CHECK(match({}, vector_key()) == sp::Status::SecretKeyMismatch);
}

TEST_CASE("match_secret_key refuses invalid keys and long scripts") {
    const Bytes script = p2wpkh(Bytes(sp::HASH160_SIZE, 0x55));
    CHECK(match(script, test::secret_key(0x00)) == sp::Status::InvalidSecretKey);
    CHECK(match(script, test::secret_key(0xff)) == sp::Status::InvalidSecretKey);
    CHECK(match(Bytes(sp::MAX_SCRIPT_SIZE, 0x00), vector_key()) == sp::Status::SecretKeyMismatch);
    CHECK(match(Bytes(sp::MAX_SCRIPT_SIZE + 1, 0x00), vector_key()) == sp::Status::InvalidLength);
}

TEST_CASE("spends_future_segwit") {
    const auto program = [](std::uint8_t version_opcode, std::size_t size) {
        return concat({{version_opcode, static_cast<std::uint8_t>(size)}, Bytes(size, 0x66)});
    };
    CHECK_FALSE(sp::spends_future_segwit({}));
    CHECK_FALSE(sp::spends_future_segwit(program(0x00, 20)));
    CHECK_FALSE(sp::spends_future_segwit(program(0x00, 32)));
    CHECK_FALSE(sp::spends_future_segwit(program(0x51, 32)));
    CHECK(sp::spends_future_segwit(program(0x52, 32)));
    CHECK(sp::spends_future_segwit(program(0x60, 32)));
    CHECK(sp::spends_future_segwit(program(0x52, 2)));
    CHECK(sp::spends_future_segwit(program(0x60, 40)));
    CHECK_FALSE(sp::spends_future_segwit(program(0x52, 1)));
    CHECK_FALSE(sp::spends_future_segwit(program(0x52, 41)));
    CHECK_FALSE(sp::spends_future_segwit(program(0x61, 32)));
    CHECK_FALSE(sp::spends_future_segwit(program(0x4f, 32)));

    SUBCASE("the push must cover the rest of the script") {
        Bytes script = program(0x52, 32);
        script.at(1) = 31;
        CHECK_FALSE(sp::spends_future_segwit(script));
        script.at(1) = 33;
        CHECK_FALSE(sp::spends_future_segwit(script));
    }
}
