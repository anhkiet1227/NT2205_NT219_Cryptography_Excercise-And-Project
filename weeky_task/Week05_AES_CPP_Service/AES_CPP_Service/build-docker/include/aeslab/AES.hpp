#pragma once

#include "crypto_types.hpp"
#include "key_expansion.hpp"
#include <array>
#include <vector>

namespace aeslab {

class AES {
public:
    static constexpr std::size_t BLOCK_SIZE = 16;

    explicit AES(const Bytes& key, int keyLengthBits = 0);

    Block encrypt(const Block& plaintext) const;
    Block decrypt(const Block& ciphertext) const;
    Bytes encrypt(const Bytes& plaintext16) const;
    Bytes decrypt(const Bytes& ciphertext16) const;

    int keyLengthBits() const noexcept { return key_length_bits_; }
    int numRounds() const noexcept { return num_rounds_; }
    const std::vector<Word>& roundKeys() const noexcept { return round_keys_; }

    static const std::array<Byte, 256> S_BOX;
    static const std::array<Byte, 256> INV_S_BOX;

private:
    Bytes key_;
    int key_length_bits_{};
    int num_rounds_{};
    std::vector<Word> round_keys_;

    static State bytesToState(const Block& block);
    static Block stateToBytes(const State& state);
    static Byte gmul(Byte a, Byte b);

    static void subBytes(State& state);
    static void shiftRows(State& state);
    static void mixColumns(State& state);
    void addRoundKey(State& state, int round) const;

    static void invSubBytes(State& state);
    static void invShiftRows(State& state);
    static void invMixColumns(State& state);
};

} // namespace aeslab
