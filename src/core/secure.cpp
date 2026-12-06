#include "core/secure.hpp"

#include <cstdint>
#include <span>

#ifdef _MSC_VER
#include <windows.h>
#else
#include <cstring>
#endif

namespace sp {

void secure_wipe(std::span<std::uint8_t> buf) noexcept {
    if (buf.empty()) {
        return;
    }
#ifdef _MSC_VER
    SecureZeroMemory(buf.data(), buf.size());
#else
    // The empty asm statement tells the compiler the memory is read
    // afterwards, so the memset is not a dead store. libsecp256k1 does the
    // same in secp256k1_memclear_explicit.
    std::memset(buf.data(), 0, buf.size());
    __asm__ __volatile__("" : : "r"(buf.data()) : "memory");
#endif
}

}  // namespace sp
