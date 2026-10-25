#pragma once

#include <stddef.h>
#include <stdint.h>

#ifndef AESLAB_API
  #if defined(AESLAB_STATIC)
    #define AESLAB_API
  #elif defined(_WIN32) || defined(__CYGWIN__)
    #if defined(AESLAB_EXPORTS) || defined(aeslab_EXPORTS) || defined(AESLAB_BUILD_DLL)
      #define AESLAB_API __declspec(dllexport)
    #else
      #define AESLAB_API __declspec(dllimport)
    #endif
  #else
    #define AESLAB_API
  #endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Stable byte-oriented C ABI suitable for ctypes/cffi/JNA/Go/Rust/etc.
 *
 * mode:      ECB,CBC,CFB,OFB,CTR,GCM,GMAC,CCM,GCM-SIV,XTS,KW,KWP
 * operation: encrypt/decrypt; generate/verify and wrap/unwrap are aliases
 *
 * Null pointer + length 0 means "not supplied" for optional IV/nonce/tweak/AAD.
 * For encryption, empty IV/nonce asks the backend to generate a fresh value where supported;
 * the returned token includes the generated prefix for CBC/CFB/OFB/CTR/GCM/CCM/GCM-SIV/GMAC.
 *
 * On success: returns 0, allocates *output with malloc(); caller must call aeslab_free_buffer().
 * On failure: returns non-zero and writes a NUL-terminated message to error_buffer when available.
 */
AESLAB_API int aeslab_run(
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
);

AESLAB_API void aeslab_free_buffer(void* p);
AESLAB_API const char* aeslab_version(void);

#ifdef __cplusplus
}
#endif
