#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace aeslab {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using Word = std::array<Byte, 4>;
using Block = std::array<Byte, 16>;
using State = std::array<std::array<Byte, 4>, 4>; // state[row][column]

Bytes hexToBytes(const std::string& hex);
std::string bytesToHex(const Bytes& data);
std::string blockToHex(const Block& data);
Bytes blockToBytes(const Block& block);
Block bytesToBlock(const Bytes& data);

} // namespace aeslab
