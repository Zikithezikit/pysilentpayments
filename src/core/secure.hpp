#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace sp {

// Zeroes buf in a way the compiler cannot optimize out.
void secure_wipe(std::span<std::uint8_t> buf) noexcept;

// Fixed-size buffer for secret material. It cannot be copied and it is wiped
// when it is destroyed or moved from.
template <std::size_t N>
class SecretBytes {
public:
    SecretBytes() noexcept = default;
    ~SecretBytes() { wipe(); }

    SecretBytes(const SecretBytes&) = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;

    SecretBytes(SecretBytes&& other) noexcept : bytes_(other.bytes_) { other.wipe(); }
    SecretBytes& operator=(SecretBytes&& other) noexcept {
        if (this == &other) {
            return *this;
        }
        bytes_ = other.bytes_;
        other.wipe();
        return *this;
    }

    [[nodiscard]] std::span<std::uint8_t, N> bytes() noexcept { return bytes_; }
    [[nodiscard]] std::span<const std::uint8_t, N> bytes() const noexcept { return bytes_; }

    void wipe() noexcept { secure_wipe(bytes_); }

private:
    std::array<std::uint8_t, N> bytes_{};
};

}  // namespace sp
