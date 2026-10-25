#include "aeslab_c_api.h"
#include "aes_service.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <string>

namespace {
using aeslab::Bytes;

Bytes copy_bytes(const uint8_t* p, size_t n) {
    if (!p || n == 0) return {};
    return Bytes(p, p + n);
}

void set_error(char* buffer, size_t capacity, const std::string& message) {
    if (!buffer || capacity == 0) return;
    const size_t n = std::min(capacity - 1, message.size());
    std::memcpy(buffer, message.data(), n);
    buffer[n] = '\0';
}
}

extern "C" AESLAB_API int aeslab_run(
    const char* mode,
    const char* operation,
    const uint8_t* key, size_t key_len,
    const uint8_t* xts_key, size_t xts_key_len,
    const uint8_t* input, size_t input_len,
    const uint8_t* iv, size_t iv_len,
    const uint8_t* nonce, size_t nonce_len,
    const uint8_t* tweak, size_t tweak_len,
    const uint8_t* aad, size_t aad_len,
    int has_prefix,
    int segment_size,
    int tag_length,
    int ccm_nonce_length,
    uint8_t** output,
    size_t* output_len,
    char* error_buffer,
    size_t error_buffer_len
) {
    if (output) *output = nullptr;
    if (output_len) *output_len = 0;
    if (error_buffer && error_buffer_len) error_buffer[0] = '\0';
    if (!mode || !operation || !output || !output_len) {
        set_error(error_buffer, error_buffer_len, "mode, operation, output, and output_len are required");
        return 2;
    }

    try {
        aeslab::AESRequest r;
        r.mode = mode;
        r.operation = operation;
        r.key = copy_bytes(key, key_len);
        r.xts_key = copy_bytes(xts_key, xts_key_len);
        r.input = copy_bytes(input, input_len);
        r.iv = copy_bytes(iv, iv_len);
        r.nonce = copy_bytes(nonce, nonce_len);
        r.tweak = copy_bytes(tweak, tweak_len);
        r.aad = copy_bytes(aad, aad_len);
        r.has_prefix = has_prefix != 0;
        r.segment_size = segment_size > 0 ? segment_size : 128;
        r.tag_length = tag_length > 0 ? tag_length : 16;
        r.nonce_length = ccm_nonce_length > 0 ? ccm_nonce_length : 13;

        auto result = aeslab::execute(r);
        *output_len = result.output.size();
        if (!result.output.empty()) {
            auto* p = static_cast<uint8_t*>(std::malloc(result.output.size()));
            if (!p) throw std::bad_alloc();
            std::memcpy(p, result.output.data(), result.output.size());
            *output = p;
        }
        return 0;
    } catch (const std::exception& e) {
        set_error(error_buffer, error_buffer_len, e.what());
        return 1;
    } catch (...) {
        set_error(error_buffer, error_buffer_len, "unknown aeslab error");
        return 1;
    }
}

extern "C" AESLAB_API void aeslab_free_buffer(void* p) {
    std::free(p);
}

extern "C" AESLAB_API const char* aeslab_version(void) {
    return "1.0.0";
}
