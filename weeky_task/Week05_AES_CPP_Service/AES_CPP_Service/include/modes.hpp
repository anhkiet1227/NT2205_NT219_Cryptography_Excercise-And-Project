#pragma once

#include "AES.hpp"
#include "crypto_types.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace aeslab {

class AESModes {
public:
    static constexpr std::size_t BLOCK_SIZE = 16;

    explicit AESModes(const Bytes& key, bool verbose = false);

    // Data conversion helpers matching the Python teaching module.
    static Bytes utf8_to_bytes(const std::string& s);
    static std::string bytes_to_utf8(const Bytes& data);
    static Bytes binary_to_bytes(std::string bits);
    static std::string bytes_to_binary(const Bytes& data);

    static Bytes pkcs7_padding(const Bytes& data);
    static Bytes pkcs7_unpadding(const Bytes& data);

    // NIST SP 800-38A confidentiality modes. These use the local teaching AES primitive.
    Bytes ecb_encrypt(const Bytes& plaintext, bool pad = true) const;
    Bytes ecb_decrypt(const Bytes& ciphertext, bool unpad = true) const;

    Bytes cbc_encrypt(const Bytes& plaintext,
                      std::optional<Bytes> iv = std::nullopt,
                      bool prepend_iv = true,
                      bool pad = true);
    Bytes cbc_decrypt(const Bytes& ciphertext,
                      std::optional<Bytes> iv = std::nullopt,
                      bool has_iv = true,
                      bool unpad = true) const;

    Bytes cfb_encrypt(const Bytes& plaintext,
                      std::optional<Bytes> iv = std::nullopt,
                      int segment_size = 128,
                      bool prepend_iv = true);
    Bytes cfb_decrypt(const Bytes& ciphertext,
                      std::optional<Bytes> iv = std::nullopt,
                      bool has_iv = true,
                      int segment_size = 128) const;

    Bytes ofb_encrypt(const Bytes& plaintext,
                      std::optional<Bytes> iv = std::nullopt,
                      bool prepend_iv = true);
    Bytes ofb_decrypt(const Bytes& ciphertext,
                      std::optional<Bytes> iv = std::nullopt,
                      bool has_iv = true) const;

    Bytes ctr_encrypt(const Bytes& plaintext,
                      std::optional<Bytes> iv = std::nullopt,
                      bool prepend_iv = true);
    Bytes ctr_decrypt(const Bytes& ciphertext,
                      std::optional<Bytes> iv = std::nullopt,
                      bool has_iv = true) const;

    // Modern authenticated/specialized modes via OpenSSL EVP.
    // Output conventions intentionally match the Python source:
    // GCM/CCM/GCM-SIV: [nonce ||] ciphertext || tag
    // GMAC: [nonce ||] tag
    Bytes gcm_encrypt(const Bytes& plaintext,
                      const Bytes& associated_data = {},
                      std::optional<Bytes> nonce = std::nullopt,
                      bool prepend_nonce = true) const;
    Bytes gcm_decrypt(const Bytes& ciphertext_and_tag,
                      const Bytes& associated_data = {},
                      std::optional<Bytes> nonce = std::nullopt,
                      bool has_nonce = true) const;

    Bytes gmac(const Bytes& authenticated_data,
               std::optional<Bytes> nonce = std::nullopt,
               bool prepend_nonce = true) const;
    bool gmac_verify(const Bytes& authenticated_data,
                     const Bytes& tag_or_token,
                     std::optional<Bytes> nonce = std::nullopt,
                     bool has_nonce = true) const;

    Bytes ccm_encrypt(const Bytes& plaintext,
                      const Bytes& associated_data = {},
                      std::optional<Bytes> nonce = std::nullopt,
                      int tag_length = 16,
                      bool prepend_nonce = true) const;
    Bytes ccm_decrypt(const Bytes& ciphertext_and_tag,
                      const Bytes& associated_data = {},
                      std::optional<Bytes> nonce = std::nullopt,
                      bool has_nonce = true,
                      int nonce_length = 13,
                      int tag_length = 16) const;

    Bytes gcm_siv_encrypt(const Bytes& plaintext,
                          const Bytes& associated_data = {},
                          std::optional<Bytes> nonce = std::nullopt,
                          bool prepend_nonce = true) const;
    Bytes gcm_siv_decrypt(const Bytes& ciphertext_and_tag,
                          const Bytes& associated_data = {},
                          std::optional<Bytes> nonce = std::nullopt,
                          bool has_nonce = true) const;

    Bytes xts_encrypt(const Bytes& plaintext,
                      std::optional<Bytes> xts_key = std::nullopt,
                      std::optional<Bytes> tweak = std::nullopt,
                      std::uint64_t data_unit_number = 0) const;
    Bytes xts_decrypt(const Bytes& ciphertext,
                      std::optional<Bytes> xts_key = std::nullopt,
                      std::optional<Bytes> tweak = std::nullopt,
                      std::uint64_t data_unit_number = 0) const;

    Bytes key_wrap(const Bytes& key_to_wrap, bool pad = false) const;
    Bytes key_unwrap(const Bytes& wrapped_key, bool pad = false) const;

    const Bytes& key() const noexcept { return key_; }
    const std::optional<Bytes>& last_iv() const noexcept { return iv_; }

private:
    Bytes key_;
    AES aes_;
    bool verbose_{};
    std::optional<Bytes> iv_;

    static Bytes random_bytes(std::size_t n);
    static Bytes xor_equal(const Bytes& a, const Bytes& b);
    static Bytes xor_prefix(const Bytes& a, const Bytes& b);
    static void require_exact_block(const Bytes& data, const std::string& name);
    static void require_block_multiple(const Bytes& data, const std::string& name);
    Bytes fresh_iv(std::optional<Bytes> iv, const std::string& name = "iv");
    static void increment_be_128(Bytes& counter);

    std::string openssl_cipher_name(const std::string& suffix) const;
    static std::string openssl_error(const std::string& where);

    Bytes aead_encrypt_generic(const std::string& cipher_name,
                               const Bytes& nonce,
                               const Bytes& plaintext,
                               const Bytes& aad,
                               int tag_length) const;
    Bytes aead_decrypt_generic(const std::string& cipher_name,
                               const Bytes& nonce,
                               const Bytes& ciphertext_and_tag,
                               const Bytes& aad,
                               int tag_length) const;
};

using modes = AESModes;

} // namespace aeslab
