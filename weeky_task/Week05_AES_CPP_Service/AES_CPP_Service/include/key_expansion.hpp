#pragma once

#include "crypto_types.hpp"
#include <array>
#include <vector>

namespace aeslab {

class AESKeyExpansion {
public:
    explicit AESKeyExpansion(const Bytes& key);

    std::vector<Word> expand() const;
    std::vector<Word> keyExpansion128() const;
    std::vector<Word> keyExpansion192() const;
    std::vector<Word> keyExpansion256() const;

    std::vector<Block> roundKeysBytes() const;
    std::vector<std::string> roundKeysHex() const;

    static Word subWord(const Word& word);
    static Word rotWord(const Word& word);
    static Word xorWords(const Word& a, const Word& b);

    static const std::array<Byte, 256> S_BOX;
    static const std::array<Word, 10> RCON;

private:
    Bytes key_;
    std::vector<Word> expandGeneric(std::size_t nk, std::size_t totalWords) const;
};

// Compatibility-style alias corresponding to the Python class name.
using key_expansion = AESKeyExpansion;

} // namespace aeslab
