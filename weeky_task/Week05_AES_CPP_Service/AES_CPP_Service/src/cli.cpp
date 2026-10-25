#include "aes_service.hpp"
#include "crypto_types.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using aeslab::Bytes;

namespace {

Bytes random_bytes(std::size_t n) {
    Bytes out(n);
    if (n && RAND_bytes(out.data(), static_cast<int>(n)) != 1)
        throw std::runtime_error("RAND_bytes failed");
    return out;
}

std::string trim(std::string s) {
    auto notspace = [](unsigned char c){ return !std::isspace(c); };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), notspace));
    s.erase(std::find_if(s.rbegin(), s.rend(), notspace).base(), s.end());
    return s;
}

Bytes read_raw_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open input file: " + path);
    return Bytes(std::istreambuf_iterator<char>(f), {});
}

std::string read_text_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open input file: " + path);
    return std::string(std::istreambuf_iterator<char>(f), {});
}

Bytes read_file(const std::string& path, const std::string& format) {
    if (format == "raw") return read_raw_file(path);
    std::string s = read_text_file(path);
    if (format == "text") return Bytes(s.begin(), s.end());
    if (format == "hex") {
        s = trim(s);
        if (s.rfind("hex:", 0) == 0 || s.rfind("HEX:",0)==0) s.erase(0,4);
        return aeslab::hexToBytes(s);
    }
    throw std::invalid_argument("file format must be raw, hex, or text");
}

void write_file(const std::string& path, const Bytes& data, const std::string& format) {
    fs::path p(path);
    if (p.has_parent_path()) fs::create_directories(p.parent_path());
    std::ofstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open output file: " + path);
    if (format == "raw") f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    else if (format == "hex") f << aeslab::bytesToHex(data) << "\n";
    else if (format == "text") f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    else throw std::invalid_argument("output format must be raw, hex, or text");
}

bool utf8ish_printable(const Bytes& data) {
    for (auto b : data) {
        if (b == '\n' || b == '\r' || b == '\t') continue;
        if (b < 0x20 || b == 0x7f) return false;
    }
    return true;
}

std::string as_text(const Bytes& data) {
    return std::string(data.begin(), data.end());
}

Bytes parse_value(const std::string& value, const std::string& default_format, std::size_t random_len = 0) {
    std::string s = value;
    std::string low;
    low.reserve(s.size());
    for (char c : s) low.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    if ((low == "r" || low == "random") && random_len) return random_bytes(random_len);
    if (low.rfind("hex:", 0) == 0) return aeslab::hexToBytes(s.substr(4));
    if (low.rfind("text:", 0) == 0) return Bytes(s.begin()+5, s.end());
    if (low.rfind("file:", 0) == 0) return read_file(s.substr(5), "raw");
    if (default_format == "hex") return aeslab::hexToBytes(s);
    return Bytes(s.begin(), s.end());
}

bool parse_bool(const std::string& s, bool def=true) {
    if (s.empty()) return def;
    std::string x;
    for (char c:s) x.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    if (x=="1"||x=="yes"||x=="true"||x=="y") return true;
    if (x=="0"||x=="no"||x=="false"||x=="n") return false;
    throw std::invalid_argument("boolean value expected");
}

struct Args {
    std::map<std::string,std::string> one;
    std::vector<std::string> positional;
};

Args parse_args(int argc, char** argv) {
    Args a;
    for (int i=1;i<argc;++i) {
        std::string x=argv[i];
        if (x.rfind("--",0)==0) {
            auto eq=x.find('=');
            if (eq!=std::string::npos) { a.one[x.substr(2,eq-2)] = x.substr(eq+1); continue; }
            std::string k=x.substr(2);
            if (i+1<argc && std::string(argv[i+1]).rfind("--",0)!=0) a.one[k]=argv[++i];
            else a.one[k]="true";
        } else a.positional.push_back(x);
    }
    return a;
}

std::string get(const Args& a, const std::string& k, const std::string& def="") {
    auto it=a.one.find(k); return it==a.one.end()?def:it->second;
}

bool has(const Args& a, const std::string& k) { return a.one.find(k)!=a.one.end(); }

Bytes resolve(const Args& a,
              const std::string& value_key,
              const std::string& file_key,
              const std::string& file_fmt_key,
              const std::string& default_fmt,
              std::size_t random_len=0) {
    bool hv=has(a,value_key), hf=has(a,file_key);
    if (hv && hf) throw std::invalid_argument("Provide either --"+value_key+" or --"+file_key+", not both");
    if (hf) return read_file(get(a,file_key), get(a,file_fmt_key,"raw"));
    if (hv) return parse_value(get(a,value_key),default_fmt,random_len);
    return {};
}

void print_help() {
    std::cout << R"HELP(
AES all-modes C++ driver

Usage:
  aeslab_cli --mode MODE --operation OP [options]

Modes:
  ECB CBC CFB OFB CTR GCM GMAC CCM GCM-SIV XTS KW KWP
Operations:
  encrypt/decrypt  (generate/verify and wrap/unwrap are accepted aliases)

Byte values:
  text:hello            UTF-8 bytes
  hex:001122aabb        raw hex bytes
  R / random            random bytes where permitted
  --*-file PATH         binary or text-file input

Main options:
  --key VALUE | --key-file PATH                AES key / KEK
  --key-size 16|24|32                          random-key size (default 16)
  --xts-key VALUE | --xts-key-file PATH        32/64-byte XTS key
  --xts-key-size 32|64                         random XTS key size
  --input VALUE | --plaintext VALUE            plaintext/key material
  --ciphertext VALUE                            decryption input (hex by default)
  --input-file PATH --input-file-format raw|hex|text
  --iv VALUE | --iv-file PATH                  16-byte IV/counter
  --nonce VALUE | --nonce-file PATH            AEAD/GMAC nonce
  --tweak VALUE | --tweak-file PATH            XTS 16-byte tweak
  --aad VALUE | --aad-file PATH                AAD/authenticated data
  --has-prefix yes|no                          ciphertext/token contains IV/nonce
  --segment-size N                             CFB bits (default 128)
  --tag-length N                               CCM tag bytes (default 16)
  --nonce-length N                             CCM prefixed nonce bytes (default 13)
  --output-file PATH --output-format raw|hex|text
  --show-key-expansion                         print round keys
  --verbose                                    verbose backend

Examples:
  aeslab_cli --mode CBC --operation encrypt --key hex:000102030405060708090a0b0c0d0e0f \
             --iv R --input text:"Hello AES"

  aeslab_cli --mode GCM --operation encrypt --key R --key-size 32 --nonce R \
             --input-file picture.png --input-file-format raw --aad text:image \
             --output-file picture.aes --output-format raw

  aeslab_cli --mode GCM --operation decrypt --key hex:... --ciphertext hex:... \
             --aad text:image --has-prefix yes

If --mode is omitted, a small interactive text menu is started.
)HELP";
}

std::string prompt(const std::string& q) { std::cout<<q; std::string s; std::getline(std::cin,s); return s; }

Args interactive_args() {
    Args a;
    std::cout << "Select AES mode [ECB/CBC/CFB/OFB/CTR/GCM/GMAC/CCM/GCM-SIV/XTS/KW/KWP]:\n";
    a.one["mode"] = prompt("> ");
    a.one["operation"] = prompt("Operation [encrypt/decrypt]: ");
    std::string mode=aeslab::normalize_mode(a.one["mode"]);
    if (mode=="XTS") {
        a.one["xts-key"] = prompt("XTS key [text:/hex:/R]: ");
        a.one["tweak"] = prompt("16-byte tweak [text:/hex:/R]: ");
    } else {
        a.one["key"] = prompt("AES key / KEK [text:/hex:/R]: ");
    }
    const bool dec=aeslab::normalize_operation(a.one["operation"])=="DECRYPT";
    if (dec) a.one["ciphertext"] = prompt("Ciphertext/token/wrapped key [hex:...]: ");
    else a.one["input"] = prompt("Plaintext/key material [text:/hex:...]: ");
    if (mode=="CBC"||mode=="CFB"||mode=="OFB"||mode=="CTR") {
        if (dec) a.one["has-prefix"] = prompt("Input includes 16-byte IV prefix? [yes]: ");
        else a.one["iv"] = prompt("IV/counter [hex:/R]: ");
    }
    if (mode=="GCM"||mode=="CCM"||mode=="GCM-SIV"||mode=="GMAC") {
        if (dec) a.one["has-prefix"] = prompt("Input includes nonce prefix? [yes]: ");
        else a.one["nonce"] = prompt("Nonce [hex:/R]: ");
        a.one["aad"] = prompt("AAD/authenticated data [text:/hex:, empty allowed]: ");
    }
    return a;
}

} // namespace

int main(int argc, char** argv) {
    try {
        Args a=parse_args(argc,argv);
        if (has(a,"help")||has(a,"h")) { print_help(); return 0; }
        if (!has(a,"mode") && !has(a,"show-key-expansion")) a=interactive_args();

        int key_size=std::stoi(get(a,"key-size","16"));
        int xts_size=std::stoi(get(a,"xts-key-size","32"));
        int nonce_len=std::stoi(get(a,"nonce-length","13"));

        Bytes key=resolve(a,"key","key-file","key-file-format","text",static_cast<std::size_t>(key_size));
        if (has(a,"show-key-expansion")) {
            if (key.empty()) {
                std::string s=prompt("AES key [text:/hex:]: "); key=parse_value(s,"text");
            }
            auto rks=aeslab::key_expansion_hex(key);
            for (std::size_t i=0;i<rks.size();++i) std::cout<<"round "<<i<<": "<<rks[i]<<"\n";
            return 0;
        }

        std::string mode=aeslab::normalize_mode(get(a,"mode"));
        std::string op=aeslab::normalize_operation(get(a,"operation",get(a,"op","encrypt")));
        bool decrypting=op=="DECRYPT";

        Bytes input;
        if (decrypting) {
            if (has(a,"ciphertext")) input=parse_value(get(a,"ciphertext"),"hex");
            else if (has(a,"token")) input=parse_value(get(a,"token"),"hex");
            else if (has(a,"wrapped-key")) input=parse_value(get(a,"wrapped-key"),"hex");
            else if (has(a,"input-file")) input=read_file(get(a,"input-file"),get(a,"input-file-format","raw"));
            else if (has(a,"input")) input=parse_value(get(a,"input"),"hex");
            else throw std::invalid_argument("Decryption requires --ciphertext/--input or --input-file");
        } else {
            if (has(a,"plaintext")) input=parse_value(get(a,"plaintext"),"text");
            else if (has(a,"input")) input=parse_value(get(a,"input"),"text");
            else if (has(a,"input-file")) input=read_file(get(a,"input-file"),get(a,"input-file-format","raw"));
            else input={};
        }

        aeslab::AESRequest r;
        r.mode=mode; r.operation=op; r.key=key; r.input=input;
        r.xts_key=resolve(a,"xts-key","xts-key-file","xts-key-file-format","text",static_cast<std::size_t>(xts_size));
        r.iv=resolve(a,"iv","iv-file","iv-file-format","text",16);
        std::size_t default_nonce_len = mode=="CCM" ? static_cast<std::size_t>(nonce_len) : 12u;
        r.nonce=resolve(a,"nonce","nonce-file","nonce-file-format","text",default_nonce_len);
        r.tweak=resolve(a,"tweak","tweak-file","tweak-file-format","text",16);
        r.aad=resolve(a,"aad","aad-file","aad-file-format","text",0);
        r.has_prefix=parse_bool(get(a,"has-prefix","yes"),true);
        r.segment_size=std::stoi(get(a,"segment-size","128"));
        r.tag_length=std::stoi(get(a,"tag-length","16"));
        r.nonce_length=nonce_len;
        r.verbose=has(a,"verbose") && parse_bool(get(a,"verbose"),true);

        auto result=aeslab::execute(r);
        std::cout << "AES mode: "<<result.mode<<" | operation: "<<result.operation<<"\n";
        if (!result.note.empty()) std::cout << "Note: "<<result.note<<"\n";
        std::cout << "Result length: "<<result.output.size()<<" byte(s)\n";
        std::cout << "Result hex   : "<<aeslab::bytesToHex(result.output)<<"\n";
        if (utf8ish_printable(result.output)) std::cout << "Result text  : "<<as_text(result.output)<<"\n";

        if (has(a,"output-file")) {
            write_file(get(a,"output-file"),result.output,get(a,"output-format",get(a,"output-file-format","raw")));
            std::cout << "Saved: "<<get(a,"output-file")<<"\n";
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "ERROR: "<<e.what()<<"\n";
        return 1;
    }
}
