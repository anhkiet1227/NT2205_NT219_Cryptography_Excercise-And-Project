#include "aes_service.hpp"
#include "aeslab_c_api.h"
#include "crypto_types.hpp"

#include <cassert>
#include <cstring>
#include <iostream>

using aeslab::Bytes;

int main() {
    Bytes key = aeslab::hexToBytes("000102030405060708090a0b0c0d0e0f");
    Bytes iv  = aeslab::hexToBytes("101112131415161718191a1b1c1d1e1f");
    Bytes p{'H','e','l','l','o',' ','A','E','S',' ','C','+','+'};

    aeslab::AESRequest enc;
    enc.mode="CBC"; enc.operation="encrypt"; enc.key=key; enc.iv=iv; enc.input=p;
    auto token=aeslab::execute(enc).output;
    assert(token.size() >= 32);
    assert(std::equal(iv.begin(),iv.end(),token.begin()));

    aeslab::AESRequest dec;
    dec.mode="CBC"; dec.operation="decrypt"; dec.key=key; dec.input=token; dec.has_prefix=true;
    auto recovered=aeslab::execute(dec).output;
    assert(recovered==p);

    // GCM round trip, if OpenSSL GCM is available (expected).
    aeslab::AESRequest ge;
    ge.mode="GCM"; ge.operation="encrypt"; ge.key=key;
    ge.nonce=aeslab::hexToBytes("00112233445566778899aabb"); ge.input=p; ge.aad=Bytes{'a','a','d'};
    auto gt=aeslab::execute(ge).output;
    aeslab::AESRequest gd=ge; gd.operation="decrypt"; gd.input=gt; gd.nonce.clear(); gd.has_prefix=true;
    assert(aeslab::execute(gd).output==p);

    // C ABI smoke test: CTR encryption/decryption.
    uint8_t* out=nullptr; size_t outlen=0; char err[512]{};
    int rc=aeslab_run("CTR","encrypt",key.data(),key.size(),nullptr,0,p.data(),p.size(),iv.data(),iv.size(),nullptr,0,nullptr,0,nullptr,0,1,128,16,13,&out,&outlen,err,sizeof(err));
    assert(rc==0 && out && outlen==p.size()+16);
    Bytes ct(out,out+outlen); aeslab_free_buffer(out); out=nullptr; outlen=0;
    rc=aeslab_run("CTR","decrypt",key.data(),key.size(),nullptr,0,ct.data(),ct.size(),nullptr,0,nullptr,0,nullptr,0,nullptr,0,1,128,16,13,&out,&outlen,err,sizeof(err));
    assert(rc==0 && outlen==p.size());
    assert(std::memcmp(out,p.data(),p.size())==0); aeslab_free_buffer(out);

    auto keys=aeslab::key_expansion_hex(key);
    assert(keys.size()==11);
    assert(keys.front()=="000102030405060708090a0b0c0d0e0f");

    std::cout << "AES service/CLI-library API tests: PASS\n";
    return 0;
}
