#include "aes_service.hpp"
#include "key_expansion.hpp"
#include "modes.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace aeslab {
namespace {

std::string compact_upper(std::string s) {
    std::string out;
    out.reserve(s.size());
    for (char ch : s) {
        if (std::isspace(static_cast<unsigned char>(ch))) continue;
        if (ch == '_') ch = '-';
        out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(ch))));
    }
    return out;
}

std::optional<Bytes> optional_bytes(const Bytes& b) {
    if (b.empty()) return std::nullopt;
    return b;
}

void require_len(const Bytes& b, std::initializer_list<std::size_t> allowed, const char* name) {
    for (auto n : allowed) if (b.size() == n) return;
    throw std::invalid_argument(std::string(name) + " has invalid byte length: " + std::to_string(b.size()));
}

void require_min(const Bytes& b, std::size_t n, const char* name) {
    if (b.size() < n) throw std::invalid_argument(std::string(name) + " must be at least " + std::to_string(n) + " bytes");
}

AESModes make_modes(const std::string& mode, const AESRequest& r) {
    if (mode == "XTS") {
        require_len(r.xts_key, {32, 64}, "XTS key");
        Bytes constructor_key(r.xts_key.begin(), r.xts_key.begin() + static_cast<std::ptrdiff_t>(r.xts_key.size() / 2));
        return AESModes(constructor_key, r.verbose);
    }
    require_len(r.key, {16, 24, 32}, "AES key / KEK");
    return AESModes(r.key, r.verbose);
}

} // namespace

std::string normalize_mode(std::string mode) {
    std::string m = compact_upper(std::move(mode));
    if (m.rfind("AES-", 0) == 0) m.erase(0, 4);
    if (m == "GCMSIV") return "GCM-SIV";
    if (m == "KEYWRAP" || m == "KEY-WRAP" || m == "AESKW") return "KW";
    if (m == "KEYWRAPPAD" || m == "KEY-WRAP-PAD" || m == "AESKWP") return "KWP";
    return m;
}

std::string normalize_operation(std::string operation) {
    std::string op = compact_upper(std::move(operation));
    if (op == "E" || op == "ENC" || op == "ENCRYPTION" || op == "TAG" || op == "GENERATE" || op == "GEN" || op == "WRAP") return "ENCRYPT";
    if (op == "D" || op == "DEC" || op == "DECRYPTION" || op == "VERIFY" || op == "VER" || op == "UNWRAP") return "DECRYPT";
    return op;
}

std::string mode_note(const std::string& mode_input) {
    const auto mode = normalize_mode(mode_input);
    if (mode == "ECB") return "ECB is teaching-only and leaks plaintext patterns.";
    if (mode == "CBC" || mode == "CFB" || mode == "OFB" || mode == "CTR" || mode == "XTS")
        return mode + " provides confidentiality only; it does not authenticate ciphertext.";
    if (mode == "GCM" || mode == "CCM" || mode == "GCM-SIV")
        return mode + " authenticates ciphertext and AAD; decryption fails on invalid tag/AAD/nonce.";
    if (mode == "GMAC") return "GMAC authenticates data only; it does not encrypt plaintext.";
    if (mode == "KW" || mode == "KWP") return mode + " wraps cryptographic key material; it is not general message encryption.";
    return {};
}

AESResult execute(const AESRequest& request) {
    AESRequest r = request;
    const std::string mode = normalize_mode(r.mode);
    const std::string op = normalize_operation(r.operation);

    const std::vector<std::string> supported = {
        "ECB", "CBC", "CFB", "OFB", "CTR", "GCM", "GMAC", "CCM", "GCM-SIV", "XTS", "KW", "KWP"
    };
    if (std::find(supported.begin(), supported.end(), mode) == supported.end())
        throw std::invalid_argument("Unsupported AES mode: " + mode);
    if (op != "ENCRYPT" && op != "DECRYPT")
        throw std::invalid_argument("Unsupported operation: " + op);

    if (r.segment_size < 8 || r.segment_size > 128 || r.segment_size % 8 != 0)
        throw std::invalid_argument("CFB segment size must be byte-aligned between 8 and 128 bits");
    if (r.tag_length != 4 && r.tag_length != 6 && r.tag_length != 8 && r.tag_length != 10 &&
        r.tag_length != 12 && r.tag_length != 14 && r.tag_length != 16)
        throw std::invalid_argument("CCM tag length must be one of 4,6,8,10,12,14,16 bytes");
    if (r.nonce_length < 7 || r.nonce_length > 13)
        throw std::invalid_argument("CCM nonce_length must be 7..13");

    AESModes aes = make_modes(mode, r);
    Bytes out;

    if (op == "ENCRYPT") {
        if (mode == "XTS") {
            require_len(r.tweak, {16}, "XTS tweak");
            require_min(r.input, 16, "XTS plaintext data unit");
            out = aes.xts_encrypt(r.input, r.xts_key, r.tweak);
        } else if (mode == "ECB") {
            out = aes.ecb_encrypt(r.input);
        } else if (mode == "CBC") {
            out = aes.cbc_encrypt(r.input, optional_bytes(r.iv), true, true);
        } else if (mode == "CFB") {
            out = aes.cfb_encrypt(r.input, optional_bytes(r.iv), r.segment_size, true);
        } else if (mode == "OFB") {
            out = aes.ofb_encrypt(r.input, optional_bytes(r.iv), true);
        } else if (mode == "CTR") {
            out = aes.ctr_encrypt(r.input, optional_bytes(r.iv), true);
        } else if (mode == "GCM") {
            if (!r.nonce.empty()) require_len(r.nonce, {12}, "GCM nonce");
            out = aes.gcm_encrypt(r.input, r.aad, optional_bytes(r.nonce), true);
        } else if (mode == "CCM") {
            if (!r.nonce.empty() && (r.nonce.size() < 7 || r.nonce.size() > 13))
                throw std::invalid_argument("CCM nonce must be 7..13 bytes");
            out = aes.ccm_encrypt(r.input, r.aad, optional_bytes(r.nonce), r.tag_length, true);
        } else if (mode == "GCM-SIV") {
            if (!r.nonce.empty()) require_len(r.nonce, {12}, "GCM-SIV nonce");
            out = aes.gcm_siv_encrypt(r.input, r.aad, optional_bytes(r.nonce), true);
        } else if (mode == "GMAC") {
            if (!r.nonce.empty()) require_len(r.nonce, {12}, "GMAC nonce");
            Bytes authenticated = !r.aad.empty() ? r.aad : r.input;
            require_min(authenticated, 1, "GMAC authenticated data");
            out = aes.gmac(authenticated, optional_bytes(r.nonce), true);
        } else if (mode == "KW") {
            require_min(r.input, 16, "AES-KW key material");
            if (r.input.size() % 8 != 0) throw std::invalid_argument("AES-KW input length must be a multiple of 8 bytes");
            out = aes.key_wrap(r.input, false);
        } else if (mode == "KWP") {
            require_min(r.input, 1, "AES-KWP key material");
            out = aes.key_wrap(r.input, true);
        }
    } else {
        if (mode == "XTS") {
            require_len(r.tweak, {16}, "XTS tweak");
            require_min(r.input, 16, "XTS ciphertext data unit");
            out = aes.xts_decrypt(r.input, r.xts_key, r.tweak);
        } else if (mode == "ECB") {
            out = aes.ecb_decrypt(r.input, true);
        } else if (mode == "CBC") {
            out = aes.cbc_decrypt(r.input, optional_bytes(r.iv), r.has_prefix, true);
        } else if (mode == "CFB") {
            out = aes.cfb_decrypt(r.input, optional_bytes(r.iv), r.has_prefix, r.segment_size);
        } else if (mode == "OFB") {
            out = aes.ofb_decrypt(r.input, optional_bytes(r.iv), r.has_prefix);
        } else if (mode == "CTR") {
            out = aes.ctr_decrypt(r.input, optional_bytes(r.iv), r.has_prefix);
        } else if (mode == "GCM") {
            out = aes.gcm_decrypt(r.input, r.aad, optional_bytes(r.nonce), r.has_prefix);
        } else if (mode == "CCM") {
            out = aes.ccm_decrypt(r.input, r.aad, optional_bytes(r.nonce), r.has_prefix, r.nonce_length, r.tag_length);
        } else if (mode == "GCM-SIV") {
            out = aes.gcm_siv_decrypt(r.input, r.aad, optional_bytes(r.nonce), r.has_prefix);
        } else if (mode == "GMAC") {
            require_min(r.aad, 1, "GMAC authenticated data");
            bool ok = aes.gmac_verify(r.aad, r.input, optional_bytes(r.nonce), r.has_prefix);
            const char* text = ok ? "OK\n" : "FAILED\n";
            out.assign(text, text + std::char_traits<char>::length(text));
        } else if (mode == "KW") {
            out = aes.key_unwrap(r.input, false);
        } else if (mode == "KWP") {
            out = aes.key_unwrap(r.input, true);
        }
    }

    return AESResult{std::move(out), mode, op, mode_note(mode)};
}

std::vector<std::string> key_expansion_hex(const Bytes& key) {
    if (key.size() != 16 && key.size() != 24 && key.size() != 32)
        throw std::invalid_argument("AES key must be 16, 24, or 32 bytes");
    return AESKeyExpansion(key).roundKeysHex();
}

} // namespace aeslab
