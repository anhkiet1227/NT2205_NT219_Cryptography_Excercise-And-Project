#pragma once

#include "crypto_types.hpp"

#include <optional>
#include <string>
#include <vector>

namespace aeslab {

struct AESRequest {
    std::string mode;       // ECB, CBC, CFB, OFB, CTR, GCM, GMAC, CCM, GCM-SIV, XTS, KW, KWP
    std::string operation;  // ENCRYPT/DECRYPT; GENERATE/VERIFY and WRAP/UNWRAP are accepted aliases

    Bytes key;              // 16/24/32 bytes for normal AES/KEK
    Bytes xts_key;          // 32/64 bytes for XTS
    Bytes input;            // plaintext on encryption; ciphertext/token/wrapped key on decryption
    Bytes iv;               // classic modes; empty on encryption means generate fresh IV/counter
    Bytes nonce;            // AEAD/GMAC; empty on encryption means generate fresh nonce
    Bytes tweak;            // XTS: 16 bytes
    Bytes aad;              // AEAD AAD; GMAC authenticated data on verify

    bool has_prefix = true; // decryption token contains IV/nonce prefix
    int segment_size = 128; // CFB bits
    int tag_length = 16;    // CCM bytes
    int nonce_length = 13;  // CCM prefix parsing
    bool verbose = false;
};

struct AESResult {
    Bytes output;
    std::string mode;
    std::string operation;
    std::string note;
};

std::string normalize_mode(std::string mode);
std::string normalize_operation(std::string operation);
std::string mode_note(const std::string& mode);
AESResult execute(const AESRequest& request);

// Teaching helper corresponding to the Python driver's key-expansion display.
std::vector<std::string> key_expansion_hex(const Bytes& key);

} // namespace aeslab
