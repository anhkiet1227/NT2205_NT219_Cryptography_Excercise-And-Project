#include "modes.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>

namespace aeslab {
namespace {

using CipherPtr = std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>;
using CtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

CipherPtr fetch_cipher(const std::string& name) {
    EVP_CIPHER* raw = EVP_CIPHER_fetch(nullptr, name.c_str(), nullptr);
    if (!raw) throw std::runtime_error("OpenSSL cipher unavailable: " + name);
    return CipherPtr(raw, EVP_CIPHER_free);
}

CtxPtr make_ctx() {
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    if (!raw) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    return CtxPtr(raw, EVP_CIPHER_CTX_free);
}

Bytes concat(const Bytes& a, const Bytes& b) {
    Bytes out;
    out.reserve(a.size() + b.size());
    out.insert(out.end(), a.begin(), a.end());
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

Bytes slice(const Bytes& data, std::size_t begin, std::size_t end) {
    if (begin > end || end > data.size()) throw std::out_of_range("invalid byte slice");
    return Bytes(data.begin() + static_cast<std::ptrdiff_t>(begin),
                 data.begin() + static_cast<std::ptrdiff_t>(end));
}

Bytes little_endian_u128(std::uint64_t n) {
    Bytes out(16, 0);
    for (int i = 0; i < 8; ++i) out[static_cast<std::size_t>(i)] = static_cast<Byte>((n >> (8 * i)) & 0xFFU);
    return out;
}

bool valid_ccm_tag_length(int n) {
    return n == 4 || n == 6 || n == 8 || n == 10 || n == 12 || n == 14 || n == 16;
}

} // namespace

AESModes::AESModes(const Bytes& key, bool verbose)
    : key_(key), aes_(key), verbose_(verbose) {
    if (key_.size() != 16 && key_.size() != 24 && key_.size() != 32)
        throw std::invalid_argument("Invalid AES key length: expected 16, 24, or 32 bytes");
}

Bytes AESModes::utf8_to_bytes(const std::string& s) {
    return Bytes(s.begin(), s.end());
}

std::string AESModes::bytes_to_utf8(const Bytes& data) {
    return std::string(data.begin(), data.end());
}

Bytes AESModes::binary_to_bytes(std::string bits) {
    if (bits.rfind("0b", 0) == 0) bits.erase(0, 2);
    for (char c : bits) if (c != '0' && c != '1') throw std::invalid_argument("binary string must contain only 0 and 1");
    std::size_t pad_len = 8 - (bits.size() % 8);
    if (pad_len == 0) pad_len = 8;
    bits.push_back('1');
    bits.append(pad_len - 1, '0');
    Bytes out;
    out.reserve(bits.size() / 8);
    for (std::size_t i = 0; i < bits.size(); i += 8) {
        Byte b = 0;
        for (std::size_t j = 0; j < 8; ++j) b = static_cast<Byte>((b << 1) | (bits[i + j] - '0'));
        out.push_back(b);
    }
    return out;
}

std::string AESModes::bytes_to_binary(const Bytes& data) {
    std::string bits;
    bits.reserve(data.size() * 8);
    for (Byte b : data) {
        for (int i = 7; i >= 0; --i) bits.push_back(((b >> i) & 1U) ? '1' : '0');
    }
    auto marker = bits.find_last_of('1');
    if (marker == std::string::npos) throw std::invalid_argument("invalid reversible binary padding: missing marker bit");
    return "0b" + bits.substr(0, marker);
}

Bytes AESModes::pkcs7_padding(const Bytes& data) {
    std::size_t n = BLOCK_SIZE - (data.size() % BLOCK_SIZE);
    Bytes out = data;
    out.insert(out.end(), n, static_cast<Byte>(n));
    return out;
}

Bytes AESModes::pkcs7_unpadding(const Bytes& data) {
    if (data.empty() || data.size() % BLOCK_SIZE != 0)
        throw std::invalid_argument("PKCS#7 data must be a non-zero multiple of 16 bytes");
    Byte n = data.back();
    if (n < 1 || n > BLOCK_SIZE) throw std::invalid_argument("invalid PKCS#7 padding length");
    if (!std::all_of(data.end() - n, data.end(), [n](Byte b) { return b == n; }))
        throw std::invalid_argument("invalid PKCS#7 padding bytes");
    return Bytes(data.begin(), data.end() - n);
}

Bytes AESModes::random_bytes(std::size_t n) {
    Bytes out(n);
    if (n && RAND_bytes(out.data(), static_cast<int>(n)) != 1)
        throw std::runtime_error(openssl_error("RAND_bytes"));
    return out;
}

Bytes AESModes::xor_equal(const Bytes& a, const Bytes& b) {
    if (a.size() != b.size()) throw std::invalid_argument("XOR operands must have equal length");
    Bytes out(a.size());
    for (std::size_t i = 0; i < a.size(); ++i) out[i] = static_cast<Byte>(a[i] ^ b[i]);
    return out;
}

Bytes AESModes::xor_prefix(const Bytes& a, const Bytes& b) {
    if (b.size() < a.size()) throw std::invalid_argument("keystream/second XOR operand is too short");
    Bytes out(a.size());
    for (std::size_t i = 0; i < a.size(); ++i) out[i] = static_cast<Byte>(a[i] ^ b[i]);
    return out;
}

void AESModes::require_exact_block(const Bytes& data, const std::string& name) {
    if (data.size() != BLOCK_SIZE) throw std::invalid_argument(name + " must be exactly 16 bytes");
}

void AESModes::require_block_multiple(const Bytes& data, const std::string& name) {
    if (data.empty() || data.size() % BLOCK_SIZE != 0)
        throw std::invalid_argument(name + " length must be a non-zero multiple of 16 bytes");
}

Bytes AESModes::fresh_iv(std::optional<Bytes> iv, const std::string& name) {
    Bytes value = iv ? *iv : random_bytes(BLOCK_SIZE);
    require_exact_block(value, name);
    iv_ = value;
    if (verbose_) std::cout << name << ": " << bytesToHex(value) << "\n";
    return value;
}

void AESModes::increment_be_128(Bytes& counter) {
    require_exact_block(counter, "CTR counter block");
    for (int i = 15; i >= 0; --i) {
        counter[static_cast<std::size_t>(i)] = static_cast<Byte>(counter[static_cast<std::size_t>(i)] + 1U);
        if (counter[static_cast<std::size_t>(i)] != 0) break;
    }
}

Bytes AESModes::ecb_encrypt(const Bytes& plaintext, bool pad) const {
    Bytes data = pad ? pkcs7_padding(plaintext) : plaintext;
    if (!pad) require_block_multiple(data, "plaintext");
    Bytes out;
    out.reserve(data.size());
    for (std::size_t i = 0; i < data.size(); i += BLOCK_SIZE) {
        Block block{};
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(i), BLOCK_SIZE, block.begin());
        Block enc = aes_.encrypt(block);
        out.insert(out.end(), enc.begin(), enc.end());
    }
    return out;
}

Bytes AESModes::ecb_decrypt(const Bytes& ciphertext, bool unpad) const {
    require_block_multiple(ciphertext, "ciphertext");
    Bytes out;
    out.reserve(ciphertext.size());
    for (std::size_t i = 0; i < ciphertext.size(); i += BLOCK_SIZE) {
        Block block{};
        std::copy_n(ciphertext.begin() + static_cast<std::ptrdiff_t>(i), BLOCK_SIZE, block.begin());
        Block dec = aes_.decrypt(block);
        out.insert(out.end(), dec.begin(), dec.end());
    }
    return unpad ? pkcs7_unpadding(out) : out;
}

Bytes AESModes::cbc_encrypt(const Bytes& plaintext, std::optional<Bytes> iv, bool prepend_iv, bool pad) {
    Bytes ivb = fresh_iv(std::move(iv));
    Bytes data = pad ? pkcs7_padding(plaintext) : plaintext;
    if (!pad) require_block_multiple(data, "plaintext");
    Bytes previous = ivb;
    Bytes body;
    body.reserve(data.size());
    for (std::size_t i = 0; i < data.size(); i += BLOCK_SIZE) {
        Bytes block(data.begin() + static_cast<std::ptrdiff_t>(i), data.begin() + static_cast<std::ptrdiff_t>(i + BLOCK_SIZE));
        Block enc = aes_.encrypt(bytesToBlock(xor_equal(block, previous)));
        previous.assign(enc.begin(), enc.end());
        body.insert(body.end(), enc.begin(), enc.end());
    }
    return prepend_iv ? concat(ivb, body) : body;
}

Bytes AESModes::cbc_decrypt(const Bytes& ciphertext, std::optional<Bytes> iv, bool has_iv, bool unpad) const {
    Bytes data = ciphertext, ivb;
    if (has_iv) {
        if (data.size() < 32 || data.size() % 16 != 0)
            throw std::invalid_argument("CBC input with prepended IV must be >=32 bytes and block aligned");
        ivb = slice(data, 0, 16);
        data = slice(data, 16, data.size());
    } else {
        if (!iv) throw std::invalid_argument("iv is required when has_iv=false");
        ivb = *iv;
        require_exact_block(ivb, "iv");
        require_block_multiple(data, "ciphertext");
    }
    Bytes out;
    out.reserve(data.size());
    Bytes previous = ivb;
    for (std::size_t i = 0; i < data.size(); i += 16) {
        Bytes block = slice(data, i, i + 16);
        Bytes dec = blockToBytes(aes_.decrypt(bytesToBlock(block)));
        Bytes p = xor_equal(dec, previous);
        out.insert(out.end(), p.begin(), p.end());
        previous = block;
    }
    return unpad ? pkcs7_unpadding(out) : out;
}

Bytes AESModes::cfb_encrypt(const Bytes& plaintext, std::optional<Bytes> iv, int segment_size, bool prepend_iv) {
    if (segment_size <= 0 || segment_size > 128 || segment_size % 8 != 0)
        throw std::invalid_argument("CFB segment_size must be byte aligned in 8..128 bits");
    std::size_t seg = static_cast<std::size_t>(segment_size / 8);
    Bytes ivb = fresh_iv(std::move(iv));
    Bytes reg = ivb, body;
    body.reserve(plaintext.size());
    for (std::size_t pos = 0; pos < plaintext.size(); pos += seg) {
        std::size_t n = std::min(seg, plaintext.size() - pos);
        Bytes segment(plaintext.begin() + static_cast<std::ptrdiff_t>(pos), plaintext.begin() + static_cast<std::ptrdiff_t>(pos + n));
        Bytes stream = blockToBytes(aes_.encrypt(bytesToBlock(reg)));
        Bytes encrypted = xor_prefix(segment, stream);
        body.insert(body.end(), encrypted.begin(), encrypted.end());
        if (n == seg) {
            reg.erase(reg.begin(), reg.begin() + static_cast<std::ptrdiff_t>(seg));
            reg.insert(reg.end(), encrypted.begin(), encrypted.end());
        }
    }
    return prepend_iv ? concat(ivb, body) : body;
}

Bytes AESModes::cfb_decrypt(const Bytes& ciphertext, std::optional<Bytes> iv, bool has_iv, int segment_size) const {
    if (segment_size <= 0 || segment_size > 128 || segment_size % 8 != 0)
        throw std::invalid_argument("CFB segment_size must be byte aligned in 8..128 bits");
    std::size_t seg = static_cast<std::size_t>(segment_size / 8);
    Bytes data = ciphertext, ivb;
    if (has_iv) {
        if (data.size() < 16) throw std::invalid_argument("CFB input with IV prefix must contain at least 16 bytes");
        ivb = slice(data,0,16); data = slice(data,16,data.size());
    } else {
        if (!iv) throw std::invalid_argument("iv is required when has_iv=false");
        ivb = *iv; require_exact_block(ivb,"iv");
    }
    Bytes reg = ivb, out;
    out.reserve(data.size());
    for (std::size_t pos=0; pos<data.size(); pos+=seg) {
        std::size_t n = std::min(seg, data.size()-pos);
        Bytes segment(data.begin()+static_cast<std::ptrdiff_t>(pos), data.begin()+static_cast<std::ptrdiff_t>(pos+n));
        Bytes stream = blockToBytes(aes_.encrypt(bytesToBlock(reg)));
        Bytes p = xor_prefix(segment,stream);
        out.insert(out.end(),p.begin(),p.end());
        if (n==seg) {
            reg.erase(reg.begin(), reg.begin()+static_cast<std::ptrdiff_t>(seg));
            reg.insert(reg.end(), segment.begin(), segment.end());
        }
    }
    return out;
}

Bytes AESModes::ofb_encrypt(const Bytes& plaintext, std::optional<Bytes> iv, bool prepend_iv) {
    Bytes ivb = fresh_iv(std::move(iv));
    Bytes feedback = ivb, body;
    body.reserve(plaintext.size());
    for (std::size_t pos=0; pos<plaintext.size(); pos+=16) {
        feedback = blockToBytes(aes_.encrypt(bytesToBlock(feedback)));
        std::size_t n = std::min<std::size_t>(16, plaintext.size()-pos);
        Bytes block(plaintext.begin()+static_cast<std::ptrdiff_t>(pos), plaintext.begin()+static_cast<std::ptrdiff_t>(pos+n));
        Bytes c = xor_prefix(block,feedback);
        body.insert(body.end(),c.begin(),c.end());
    }
    return prepend_iv ? concat(ivb,body) : body;
}

Bytes AESModes::ofb_decrypt(const Bytes& ciphertext, std::optional<Bytes> iv, bool has_iv) const {
    Bytes data=ciphertext, ivb;
    if (has_iv) {
        if (data.size()<16) throw std::invalid_argument("OFB input with IV prefix must contain at least 16 bytes");
        ivb=slice(data,0,16); data=slice(data,16,data.size());
    } else {
        if (!iv) throw std::invalid_argument("iv is required when has_iv=false");
        ivb=*iv; require_exact_block(ivb,"iv");
    }
    Bytes feedback=ivb,out; out.reserve(data.size());
    for (std::size_t pos=0; pos<data.size(); pos+=16) {
        feedback=blockToBytes(aes_.encrypt(bytesToBlock(feedback)));
        std::size_t n=std::min<std::size_t>(16,data.size()-pos);
        Bytes block(data.begin()+static_cast<std::ptrdiff_t>(pos), data.begin()+static_cast<std::ptrdiff_t>(pos+n));
        Bytes p=xor_prefix(block,feedback); out.insert(out.end(),p.begin(),p.end());
    }
    return out;
}

Bytes AESModes::ctr_encrypt(const Bytes& plaintext, std::optional<Bytes> iv, bool prepend_iv) {
    Bytes ivb=fresh_iv(std::move(iv));
    Bytes counter=ivb,body; body.reserve(plaintext.size());
    for (std::size_t pos=0; pos<plaintext.size(); pos+=16) {
        Bytes ks=blockToBytes(aes_.encrypt(bytesToBlock(counter)));
        std::size_t n=std::min<std::size_t>(16,plaintext.size()-pos);
        Bytes block(plaintext.begin()+static_cast<std::ptrdiff_t>(pos),plaintext.begin()+static_cast<std::ptrdiff_t>(pos+n));
        Bytes c=xor_prefix(block,ks); body.insert(body.end(),c.begin(),c.end());
        increment_be_128(counter);
    }
    return prepend_iv ? concat(ivb,body) : body;
}

Bytes AESModes::ctr_decrypt(const Bytes& ciphertext, std::optional<Bytes> iv, bool has_iv) const {
    Bytes data=ciphertext,ivb;
    if (has_iv) {
        if (data.size()<16) throw std::invalid_argument("CTR input with counter prefix must contain at least 16 bytes");
        ivb=slice(data,0,16); data=slice(data,16,data.size());
    } else {
        if (!iv) throw std::invalid_argument("iv is required when has_iv=false");
        ivb=*iv; require_exact_block(ivb,"iv");
    }
    Bytes counter=ivb,out; out.reserve(data.size());
    for (std::size_t pos=0; pos<data.size(); pos+=16) {
        Bytes ks=blockToBytes(aes_.encrypt(bytesToBlock(counter)));
        std::size_t n=std::min<std::size_t>(16,data.size()-pos);
        Bytes block(data.begin()+static_cast<std::ptrdiff_t>(pos),data.begin()+static_cast<std::ptrdiff_t>(pos+n));
        Bytes p=xor_prefix(block,ks); out.insert(out.end(),p.begin(),p.end());
        increment_be_128(counter);
    }
    return out;
}

std::string AESModes::openssl_cipher_name(const std::string& suffix) const {
    return "AES-" + std::to_string(key_.size()*8) + "-" + suffix;
}

std::string AESModes::openssl_error(const std::string& where) {
    unsigned long err = ERR_get_error();
    if (!err) return where + " failed";
    char buf[256]; ERR_error_string_n(err,buf,sizeof(buf));
    return where + " failed: " + std::string(buf);
}

Bytes AESModes::aead_encrypt_generic(const std::string& cipher_name, const Bytes& nonce,
                                     const Bytes& plaintext, const Bytes& aad, int tag_length) const {
    auto cipher=fetch_cipher(cipher_name); auto ctx=make_ctx();
    if (EVP_EncryptInit_ex(ctx.get(),cipher.get(),nullptr,nullptr,nullptr)!=1)
        throw std::runtime_error(openssl_error("EVP_EncryptInit_ex"));
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_IVLEN,static_cast<int>(nonce.size()),nullptr)!=1)
        throw std::runtime_error(openssl_error("EVP_CTRL_AEAD_SET_IVLEN"));
    if (EVP_EncryptInit_ex(ctx.get(),nullptr,nullptr,key_.data(),nonce.data())!=1)
        throw std::runtime_error(openssl_error("EVP_EncryptInit_ex key/nonce"));

    int len=0;
    if (!aad.empty() && EVP_EncryptUpdate(ctx.get(),nullptr,&len,aad.data(),static_cast<int>(aad.size()))!=1)
        throw std::runtime_error(openssl_error("EVP_EncryptUpdate AAD"));
    Bytes out(plaintext.size()+32); int total=0;
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx.get(),out.data(),&len,plaintext.data(),static_cast<int>(plaintext.size()))!=1)
            throw std::runtime_error(openssl_error("EVP_EncryptUpdate"));
        total+=len;
    }
    if (EVP_EncryptFinal_ex(ctx.get(),out.data()+total,&len)!=1)
        throw std::runtime_error(openssl_error("EVP_EncryptFinal_ex"));
    total+=len; out.resize(static_cast<std::size_t>(total));
    Bytes tag(static_cast<std::size_t>(tag_length));
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_GET_TAG,tag_length,tag.data())!=1)
        throw std::runtime_error(openssl_error("EVP_CTRL_AEAD_GET_TAG"));
    out.insert(out.end(),tag.begin(),tag.end());
    return out;
}

Bytes AESModes::aead_decrypt_generic(const std::string& cipher_name, const Bytes& nonce,
                                     const Bytes& ciphertext_and_tag, const Bytes& aad, int tag_length) const {
    if (ciphertext_and_tag.size() < static_cast<std::size_t>(tag_length))
        throw std::invalid_argument("AEAD input is shorter than authentication tag");
    Bytes ct=slice(ciphertext_and_tag,0,ciphertext_and_tag.size()-static_cast<std::size_t>(tag_length));
    Bytes tag=slice(ciphertext_and_tag,ciphertext_and_tag.size()-static_cast<std::size_t>(tag_length),ciphertext_and_tag.size());
    auto cipher=fetch_cipher(cipher_name); auto ctx=make_ctx();
    if (EVP_DecryptInit_ex(ctx.get(),cipher.get(),nullptr,nullptr,nullptr)!=1)
        throw std::runtime_error(openssl_error("EVP_DecryptInit_ex"));
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_IVLEN,static_cast<int>(nonce.size()),nullptr)!=1)
        throw std::runtime_error(openssl_error("EVP_CTRL_AEAD_SET_IVLEN"));
    if (EVP_DecryptInit_ex(ctx.get(),nullptr,nullptr,key_.data(),nonce.data())!=1)
        throw std::runtime_error(openssl_error("EVP_DecryptInit_ex key/nonce"));
    // Set the expected tag before processing ciphertext. This ordering works for
    // GCM and is required by some provider implementations of AES-GCM-SIV.
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_TAG,tag_length,tag.data())!=1)
        throw std::runtime_error(openssl_error("EVP_CTRL_AEAD_SET_TAG"));
    int len=0;
    if (!aad.empty() && EVP_DecryptUpdate(ctx.get(),nullptr,&len,aad.data(),static_cast<int>(aad.size()))!=1)
        throw std::runtime_error(openssl_error("EVP_DecryptUpdate AAD"));
    Bytes out(ct.size()+32); int total=0;
    if (!ct.empty()) {
        if (EVP_DecryptUpdate(ctx.get(),out.data(),&len,ct.data(),static_cast<int>(ct.size()))!=1)
            throw std::runtime_error(openssl_error("EVP_DecryptUpdate"));
        total+=len;
    }
    int ok=EVP_DecryptFinal_ex(ctx.get(),out.data()+total,&len);
    if (ok!=1) throw std::runtime_error("AEAD authentication failed");
    total+=len; out.resize(static_cast<std::size_t>(total));
    return out;
}

Bytes AESModes::gcm_encrypt(const Bytes& plaintext,const Bytes& aad,std::optional<Bytes> nonce,bool prepend_nonce) const {
    Bytes n=nonce ? *nonce : random_bytes(12);
    if (n.size()!=12) throw std::invalid_argument("AES-GCM nonce should be 12 bytes");
    Bytes body=aead_encrypt_generic(openssl_cipher_name("GCM"),n,plaintext,aad,16);
    return prepend_nonce ? concat(n,body) : body;
}

Bytes AESModes::gcm_decrypt(const Bytes& input,const Bytes& aad,std::optional<Bytes> nonce,bool has_nonce) const {
    Bytes n,body=input;
    if (has_nonce) {
        if (input.size()<28) throw std::invalid_argument("AES-GCM input must contain nonce + ciphertext/tag");
        n=slice(input,0,12); body=slice(input,12,input.size());
    } else {
        if (!nonce) throw std::invalid_argument("nonce is required when has_nonce=false");
        n=*nonce; if (n.size()!=12) throw std::invalid_argument("AES-GCM nonce should be 12 bytes");
    }
    return aead_decrypt_generic(openssl_cipher_name("GCM"),n,body,aad,16);
}

Bytes AESModes::gmac(const Bytes& authenticated_data,std::optional<Bytes> nonce,bool prepend_nonce) const {
    Bytes n=nonce ? *nonce : random_bytes(12);
    if (n.size()!=12) throw std::invalid_argument("GMAC nonce should be 12 bytes");
    Bytes tag=aead_encrypt_generic(openssl_cipher_name("GCM"),n,{},authenticated_data,16);
    return prepend_nonce ? concat(n,tag) : tag;
}

bool AESModes::gmac_verify(const Bytes& authenticated_data,const Bytes& token,std::optional<Bytes> nonce,bool has_nonce) const {
    try {
        Bytes n,tag=token;
        if (has_nonce) {
            if (token.size()!=28) throw std::invalid_argument("GMAC token with nonce must be 28 bytes");
            n=slice(token,0,12); tag=slice(token,12,28);
        } else {
            if (!nonce) throw std::invalid_argument("nonce is required when has_nonce=false");
            n=*nonce;
        }
        auto p=aead_decrypt_generic(openssl_cipher_name("GCM"),n,tag,authenticated_data,16);
        return p.empty();
    } catch (...) { return false; }
}

Bytes AESModes::ccm_encrypt(const Bytes& plaintext,const Bytes& aad,std::optional<Bytes> nonce,int tag_length,bool prepend_nonce) const {
    if (!valid_ccm_tag_length(tag_length)) throw std::invalid_argument("CCM tag length must be 4,6,8,10,12,14,16");
    Bytes n=nonce ? *nonce : random_bytes(13);
    if (n.size()<7 || n.size()>13) throw std::invalid_argument("CCM nonce must be 7..13 bytes");
    auto cipher=fetch_cipher(openssl_cipher_name("CCM")); auto ctx=make_ctx();
    if (EVP_EncryptInit_ex(ctx.get(),cipher.get(),nullptr,nullptr,nullptr)!=1) throw std::runtime_error(openssl_error("CCM init"));
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_IVLEN,static_cast<int>(n.size()),nullptr)!=1) throw std::runtime_error(openssl_error("CCM ivlen"));
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_TAG,tag_length,nullptr)!=1) throw std::runtime_error(openssl_error("CCM taglen"));
    if (EVP_EncryptInit_ex(ctx.get(),nullptr,nullptr,key_.data(),n.data())!=1) throw std::runtime_error(openssl_error("CCM key/nonce"));
    int len=0;
    if (EVP_EncryptUpdate(ctx.get(),nullptr,&len,nullptr,static_cast<int>(plaintext.size()))!=1) throw std::runtime_error(openssl_error("CCM length"));
    if (!aad.empty() && EVP_EncryptUpdate(ctx.get(),nullptr,&len,aad.data(),static_cast<int>(aad.size()))!=1) throw std::runtime_error(openssl_error("CCM AAD"));
    Bytes ct(plaintext.size());
    if (!plaintext.empty() && EVP_EncryptUpdate(ctx.get(),ct.data(),&len,plaintext.data(),static_cast<int>(plaintext.size()))!=1) throw std::runtime_error(openssl_error("CCM encrypt"));
    ct.resize(static_cast<std::size_t>(len));
    Bytes tag(static_cast<std::size_t>(tag_length));
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_GET_TAG,tag_length,tag.data())!=1) throw std::runtime_error(openssl_error("CCM get tag"));
    ct.insert(ct.end(),tag.begin(),tag.end());
    return prepend_nonce ? concat(n,ct) : ct;
}

Bytes AESModes::ccm_decrypt(const Bytes& input,const Bytes& aad,std::optional<Bytes> nonce,bool has_nonce,int nonce_length,int tag_length) const {
    if (!valid_ccm_tag_length(tag_length)) throw std::invalid_argument("CCM tag length must be 4,6,8,10,12,14,16");
    if (nonce_length<7 || nonce_length>13) throw std::invalid_argument("CCM nonce_length must be 7..13");
    Bytes n,body=input;
    if (has_nonce) {
        if (input.size()<static_cast<std::size_t>(nonce_length+tag_length)) throw std::invalid_argument("CCM input too short");
        n=slice(input,0,static_cast<std::size_t>(nonce_length)); body=slice(input,static_cast<std::size_t>(nonce_length),input.size());
    } else {
        if (!nonce) throw std::invalid_argument("nonce is required when has_nonce=false");
        n=*nonce; if (n.size()<7 || n.size()>13) throw std::invalid_argument("CCM nonce must be 7..13 bytes");
    }
    if (body.size()<static_cast<std::size_t>(tag_length)) throw std::invalid_argument("CCM body shorter than tag");
    Bytes ct=slice(body,0,body.size()-static_cast<std::size_t>(tag_length));
    Bytes tag=slice(body,body.size()-static_cast<std::size_t>(tag_length),body.size());
    auto cipher=fetch_cipher(openssl_cipher_name("CCM")); auto ctx=make_ctx();
    if (EVP_DecryptInit_ex(ctx.get(),cipher.get(),nullptr,nullptr,nullptr)!=1) throw std::runtime_error(openssl_error("CCM init"));
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_IVLEN,static_cast<int>(n.size()),nullptr)!=1) throw std::runtime_error(openssl_error("CCM ivlen"));
    if (EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_TAG,tag_length,tag.data())!=1) throw std::runtime_error(openssl_error("CCM expected tag"));
    if (EVP_DecryptInit_ex(ctx.get(),nullptr,nullptr,key_.data(),n.data())!=1) throw std::runtime_error(openssl_error("CCM key/nonce"));
    int len=0;
    if (EVP_DecryptUpdate(ctx.get(),nullptr,&len,nullptr,static_cast<int>(ct.size()))!=1) throw std::runtime_error(openssl_error("CCM length"));
    if (!aad.empty() && EVP_DecryptUpdate(ctx.get(),nullptr,&len,aad.data(),static_cast<int>(aad.size()))!=1) throw std::runtime_error(openssl_error("CCM AAD"));
    Bytes out(ct.size());
    int ok=EVP_DecryptUpdate(ctx.get(),out.data(),&len,ct.data(),static_cast<int>(ct.size()));
    if (ok!=1) throw std::runtime_error("CCM authentication failed");
    out.resize(static_cast<std::size_t>(len));
    return out;
}

Bytes AESModes::gcm_siv_encrypt(const Bytes& plaintext,const Bytes& aad,std::optional<Bytes> nonce,bool prepend_nonce) const {
    Bytes n=nonce ? *nonce : random_bytes(12);
    if (n.size()!=12) throw std::invalid_argument("AES-GCM-SIV nonce must be 12 bytes");
    Bytes body=aead_encrypt_generic(openssl_cipher_name("GCM-SIV"),n,plaintext,aad,16);
    return prepend_nonce ? concat(n,body) : body;
}

Bytes AESModes::gcm_siv_decrypt(const Bytes& input,const Bytes& aad,std::optional<Bytes> nonce,bool has_nonce) const {
    Bytes n,body=input;
    if (has_nonce) {
        if (input.size()<28) throw std::invalid_argument("AES-GCM-SIV input too short");
        n=slice(input,0,12); body=slice(input,12,input.size());
    } else {
        if (!nonce) throw std::invalid_argument("nonce is required when has_nonce=false");
        n=*nonce; if (n.size()!=12) throw std::invalid_argument("AES-GCM-SIV nonce must be 12 bytes");
    }
    return aead_decrypt_generic(openssl_cipher_name("GCM-SIV"),n,body,aad,16);
}

Bytes AESModes::xts_encrypt(const Bytes& plaintext,std::optional<Bytes> xts_key,std::optional<Bytes> tweak,std::uint64_t data_unit_number) const {
    Bytes k=xts_key ? *xts_key : key_;
    if (k.size()!=32 && k.size()!=64) throw std::invalid_argument("AES-XTS requires 32-byte or 64-byte double-length key");
    if (plaintext.size()<16) throw std::invalid_argument("AES-XTS requires at least 16 bytes");
    Bytes tw=tweak ? *tweak : little_endian_u128(data_unit_number); require_exact_block(tw,"tweak");
    std::string name = k.size()==32 ? "AES-128-XTS" : "AES-256-XTS";
    auto cipher=fetch_cipher(name); auto ctx=make_ctx();
    if (EVP_EncryptInit_ex(ctx.get(),cipher.get(),nullptr,k.data(),tw.data())!=1) throw std::runtime_error(openssl_error("XTS init"));
    EVP_CIPHER_CTX_set_padding(ctx.get(),0);
    Bytes out(plaintext.size()+16); int len=0,total=0;
    if (EVP_EncryptUpdate(ctx.get(),out.data(),&len,plaintext.data(),static_cast<int>(plaintext.size()))!=1)
        throw std::runtime_error(openssl_error("XTS update"));
    total += len;
    if (EVP_EncryptFinal_ex(ctx.get(),out.data()+total,&len)!=1)
        throw std::runtime_error(openssl_error("XTS final"));
    total += len;
    out.resize(static_cast<std::size_t>(total));
    return out;
}

Bytes AESModes::xts_decrypt(const Bytes& ciphertext,std::optional<Bytes> xts_key,std::optional<Bytes> tweak,std::uint64_t data_unit_number) const {
    Bytes k=xts_key ? *xts_key : key_;
    if (k.size()!=32 && k.size()!=64) throw std::invalid_argument("AES-XTS requires 32-byte or 64-byte double-length key");
    if (ciphertext.size()<16) throw std::invalid_argument("AES-XTS requires at least 16 bytes");
    Bytes tw=tweak ? *tweak : little_endian_u128(data_unit_number); require_exact_block(tw,"tweak");
    std::string name = k.size()==32 ? "AES-128-XTS" : "AES-256-XTS";
    auto cipher=fetch_cipher(name); auto ctx=make_ctx();
    if (EVP_DecryptInit_ex(ctx.get(),cipher.get(),nullptr,k.data(),tw.data())!=1) throw std::runtime_error(openssl_error("XTS init"));
    EVP_CIPHER_CTX_set_padding(ctx.get(),0);
    Bytes out(ciphertext.size()+16); int len=0,total=0;
    if (EVP_DecryptUpdate(ctx.get(),out.data(),&len,ciphertext.data(),static_cast<int>(ciphertext.size()))!=1)
        throw std::runtime_error(openssl_error("XTS update"));
    total += len;
    if (EVP_DecryptFinal_ex(ctx.get(),out.data()+total,&len)!=1)
        throw std::runtime_error(openssl_error("XTS final"));
    total += len;
    out.resize(static_cast<std::size_t>(total));
    return out;
}

Bytes AESModes::key_wrap(const Bytes& key_to_wrap,bool pad) const {
    if (!pad && (key_to_wrap.size()<16 || key_to_wrap.size()%8!=0)) throw std::invalid_argument("AES-KW requires input length >=16 and multiple of 8");
    if (pad && key_to_wrap.empty()) throw std::invalid_argument("AES-KWP input cannot be empty");
    std::string name=openssl_cipher_name(pad ? "WRAP-PAD" : "WRAP");
    auto cipher=fetch_cipher(name); auto ctx=make_ctx();
    EVP_CIPHER_CTX_set_flags(ctx.get(),EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (EVP_EncryptInit_ex(ctx.get(),cipher.get(),nullptr,key_.data(),nullptr)!=1) throw std::runtime_error(openssl_error("KW init"));
    Bytes out(key_to_wrap.size()+32); int len=0,total=0;
    if (EVP_EncryptUpdate(ctx.get(),out.data(),&len,key_to_wrap.data(),static_cast<int>(key_to_wrap.size()))!=1)
        throw std::runtime_error(openssl_error("KW update"));
    total += len;
    if (EVP_EncryptFinal_ex(ctx.get(),out.data()+total,&len)!=1)
        throw std::runtime_error(openssl_error("KW final"));
    total += len;
    out.resize(static_cast<std::size_t>(total));
    return out;
}

Bytes AESModes::key_unwrap(const Bytes& wrapped_key,bool pad) const {
    std::string name=openssl_cipher_name(pad ? "WRAP-PAD" : "WRAP");
    auto cipher=fetch_cipher(name); auto ctx=make_ctx();
    EVP_CIPHER_CTX_set_flags(ctx.get(),EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (EVP_DecryptInit_ex(ctx.get(),cipher.get(),nullptr,key_.data(),nullptr)!=1) throw std::runtime_error(openssl_error("KW init"));
    Bytes out(wrapped_key.size()+16); int len=0,total=0;
    if (EVP_DecryptUpdate(ctx.get(),out.data(),&len,wrapped_key.data(),static_cast<int>(wrapped_key.size()))!=1)
        throw std::runtime_error("AES key unwrap integrity check failed");
    total += len;
    if (EVP_DecryptFinal_ex(ctx.get(),out.data()+total,&len)!=1)
        throw std::runtime_error("AES key unwrap integrity check failed");
    total += len;
    out.resize(static_cast<std::size_t>(total));
    return out;
}

} // namespace aeslab
