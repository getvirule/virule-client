#pragma once
// OpenSSL 3.5 LTS primitives for VIRULE's post-quantum migration
// (docs/specs/post-quantum-cryptography.md sections 1 and 8).
//
// ONE place that touches libcrypto for: ML-DSA-65 (FIPS 204, pure, EMPTY
// context, hedged signing), Ed25519 verification of HYBRID documents
// (RFC 8032; legacy Ed25519 documents stay on the vendored TweetNaCl,
// unchanged), SHA-256 and the OS random source.
//
// INITIALIZATION. ensure_openssl() runs OPENSSL_init_crypto with
// OPENSSL_INIT_NO_LOAD_CONFIG before any other OpenSSL call this process
// makes, so no openssl.cnf, OPENSSL_CONF, engine or provider module on the
// machine is ever loaded into a VIRULE process (the config "once" control is
// shared, so a later LOAD_CONFIG request, libcurl's included, cannot load it
// either). Every function here calls it first.
//
// Link: libcrypto.lib (third_party/pqc_native, static /MT) plus crypt32,
// ws2_32, advapi32, user32, bcrypt.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#endif

namespace virule::core::pqc {

inline constexpr size_t kMlDsa65PublicKeyBytes = 1952;
inline constexpr size_t kMlDsa65SignatureBytes = 3309;
inline constexpr size_t kMlDsa65SeedBytes = 32;
inline constexpr size_t kEd25519PublicKeyBytes = 32;
inline constexpr size_t kEd25519SignatureBytes = 64;

inline void ensure_openssl() {
    static std::once_flag once;
    std::call_once(once, [] {
        (void)OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_NO_ATEXIT, nullptr);
    });
}

inline void secure_zero(void* p, size_t n) {
    if (p && n) OPENSSL_cleanse(p, n);
}

// The OS random source (BCryptGenRandom, system-preferred RNG).
inline bool os_random(unsigned char* out, size_t n) {
#if defined(_WIN32)
    return BCryptGenRandom(nullptr, out, static_cast<ULONG>(n),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    (void)out; (void)n;
    return false;
#endif
}

inline bool sha256(const unsigned char* data, size_t n, unsigned char out[32]) {
    ensure_openssl();
    unsigned int len = 0;
    return EVP_Digest(data, n, out, &len, EVP_sha256(), nullptr) == 1 && len == 32;
}

inline std::string to_lower_hex(const unsigned char* b, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(d[b[i] >> 4]);
        s.push_back(d[b[i] & 15]);
    }
    return s;
}

// The fingerprint of an ML-DSA-65 public key: lowercase hex SHA-256 of the
// raw 1952 bytes (spec section 3). Empty on a wrong length.
inline std::string mldsa65_fingerprint(const std::vector<unsigned char>& pub) {
    if (pub.size() != kMlDsa65PublicKeyBytes) return "";
    unsigned char h[32];
    if (!sha256(pub.data(), pub.size(), h)) return "";
    return to_lower_hex(h, 32);
}

namespace detail {

struct PkeyFree { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct MdCtxFree { void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); } };
struct PkeyCtxFree { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };

inline bool one_shot_verify(EVP_PKEY* key, const unsigned char* msg, size_t msg_len,
                            const unsigned char* sig, size_t sig_len) {
    std::unique_ptr<EVP_MD_CTX, MdCtxFree> ctx(EVP_MD_CTX_new());
    if (!ctx) return false;
    if (EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, key, nullptr) != 1) {
        return false;
    }
    return EVP_DigestVerify(ctx.get(), sig, sig_len, msg, msg_len) == 1;
}

// An ML-DSA-65 key pair regenerated from its 32-byte seed (FIPS 204
// ML-DSA.KeyGen_internal), the representation every VIRULE custody file,
// Worker secret and sidecar stores.
inline EVP_PKEY* mldsa65_from_seed(const unsigned char seed[kMlDsa65SeedBytes]) {
    ensure_openssl();
    std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree> ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr));
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1) return nullptr;
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
                                          const_cast<unsigned char*>(seed),
                                          kMlDsa65SeedBytes),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY* key = nullptr;
    if (EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, params) != 1) return nullptr;
    return key;
}

} // namespace detail

// ML-DSA-65 (pure, empty context) verification. Wrong lengths verify false.
inline bool mldsa65_verify(const unsigned char* pub, size_t pub_len,
                           const unsigned char* msg, size_t msg_len,
                           const unsigned char* sig, size_t sig_len) {
    if (pub_len != kMlDsa65PublicKeyBytes || sig_len != kMlDsa65SignatureBytes) return false;
    ensure_openssl();
    std::unique_ptr<EVP_PKEY, detail::PkeyFree> key(
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-65", nullptr, pub, pub_len));
    if (!key) return false;
    return detail::one_shot_verify(key.get(), msg, msg_len, sig, sig_len);
}

// Ed25519 (RFC 8032 pure) verification through OpenSSL, for the Ed25519
// component of HYBRID documents and proofs. Rejects non-canonical S.
inline bool ed25519_verify(const unsigned char* pub, size_t pub_len,
                           const unsigned char* msg, size_t msg_len,
                           const unsigned char* sig, size_t sig_len) {
    if (pub_len != kEd25519PublicKeyBytes || sig_len != kEd25519SignatureBytes) return false;
    ensure_openssl();
    std::unique_ptr<EVP_PKEY, detail::PkeyFree> key(
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ED25519", nullptr, pub, pub_len));
    if (!key) return false;
    return detail::one_shot_verify(key.get(), msg, msg_len, sig, sig_len);
}

// The raw ML-DSA-65 public key of a seed. False on any failure.
inline bool mldsa65_public_from_seed(const unsigned char seed[kMlDsa65SeedBytes],
                                     std::vector<unsigned char>& pub) {
    pub.clear();
    std::unique_ptr<EVP_PKEY, detail::PkeyFree> key(detail::mldsa65_from_seed(seed));
    if (!key) return false;
    pub.resize(kMlDsa65PublicKeyBytes);
    size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, pub.data(),
                                        pub.size(), &len) != 1 ||
        len != kMlDsa65PublicKeyBytes) {
        pub.clear();
        return false;
    }
    return true;
}

// ML-DSA-65 signature (pure, empty context, hedged) by the key a seed
// regenerates. False on any failure.
inline bool mldsa65_sign(const unsigned char seed[kMlDsa65SeedBytes],
                         const unsigned char* msg, size_t msg_len,
                         std::vector<unsigned char>& sig) {
    sig.clear();
    std::unique_ptr<EVP_PKEY, detail::PkeyFree> key(detail::mldsa65_from_seed(seed));
    if (!key) return false;
    std::unique_ptr<EVP_MD_CTX, detail::MdCtxFree> ctx(EVP_MD_CTX_new());
    if (!ctx) return false;
    if (EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, key.get(), nullptr) != 1) {
        return false;
    }
    size_t len = 0;
    if (EVP_DigestSign(ctx.get(), nullptr, &len, msg, msg_len) != 1 || len != kMlDsa65SignatureBytes) {
        return false;
    }
    sig.resize(len);
    if (EVP_DigestSign(ctx.get(), sig.data(), &len, msg, msg_len) != 1 ||
        len != kMlDsa65SignatureBytes) {
        sig.clear();
        return false;
    }
    return true;
}

} // namespace virule::core::pqc
