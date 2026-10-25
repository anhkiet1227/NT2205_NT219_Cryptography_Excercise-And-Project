#include "crypto_types.hpp"

#include <cctype>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace aeslab {

Bytes hexToBytes(const std::string& input) {
    std::string hex;
    hex.reserve(input.size());
    for (char ch : input) {
        if (!std::isspace(static_cast<unsigned char>(ch))) hex.push_back(ch);
    }
    if (hex.rfind("0x", 0) == 0 || hex.rfind("0X", 0) == 0) hex.erase(0, 2);
    if (hex.size() % 2 != 0) throw std::invalid_argument("hex string must contain an even number of digits");

    Bytes out;
    out.reserve(hex.size() / 2);
    auto value = [](char c) -> int {
        if ('0' <= c && c <= '9') return c - '0';
        if ('a' <= c && c <= 'f') return 10 + c - 'a';
        if ('A' <= c && c <= 'F') return 10 + c - 'A';
        return -1;
    };
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        int hi = value(hex[i]), lo = value(hex[i + 1]);
        if (hi < 0 || lo < 0) throw std::invalid_argument("invalid hexadecimal input");
        out.push_back(static_cast<Byte>((hi << 4) | lo));
    }
    return out;
}

std::string bytesToHex(const Bytes& data) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (Byte b : data) oss << std::setw(2) << static_cast<unsigned>(b);
    return oss.str();
}

std::string blockToHex(const Block& data) {
    return bytesToHex(Bytes(data.begin(), data.end()));
}

Bytes blockToBytes(const Block& block) {
    return Bytes(block.begin(), block.end());
}

Block bytesToBlock(const Bytes& data) {
    if (data.size() != 16) throw std::invalid_argument("AES block must be exactly 16 bytes");
    Block b{};
    std::copy(data.begin(), data.end(), b.begin());
    return b;
}

} // namespace aeslab
