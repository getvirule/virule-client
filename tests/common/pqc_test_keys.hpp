#pragma once
// TEST KEYS ONLY (post-quantum spec section 2: "Test keys exist only in test
// fixtures, never in these tables"). Each run generates fresh hybrid key
// pairs (Ed25519 through the vendored TweetNaCl, ML-DSA-65 through OpenSSL
// 3.5) and a KeyEntry table over them, so a test signs documents exactly as
// the service and the release engines do (the `vh1.` token over the
// identical message bytes) and verifies them through the same
// virule/core/pqc code the Client ships. Nothing here is ever compiled into
// the Client.

#include <string>
#include <vector>

#include "virule/core/dev_machine_proof.hpp"
#include "virule/core/pqc/base64url.hpp"
#include "virule/core/pqc/hybrid_signature.hpp"
#include "virule/core/pqc/openssl_crypto.hpp"

namespace testkeys {

namespace dmp = virule::core::dev_machine::proof;
namespace pqc = virule::core::pqc;

struct TestKey {
    std::string kid;
    pqc::Purpose purpose = pqc::Purpose::Manifest;
    unsigned char ed_seed[32]{};
    unsigned char ed_pk[32]{};
    unsigned char ml_seed[32]{};
    std::vector<unsigned char> ml_pub;
    std::string ed_hex;
    std::string ml_b64;
};

inline TestKey make(const std::string& kid, pqc::Purpose p) {
    TestKey k;
    k.kid = kid;
    k.purpose = p;
    (void)pqc::os_random(k.ed_seed, 32);
    dmp::detail::public_from_seed(k.ed_seed, k.ed_pk);
    (void)pqc::os_random(k.ml_seed, 32);
    (void)pqc::mldsa65_public_from_seed(k.ml_seed, k.ml_pub);
    k.ed_hex = pqc::to_lower_hex(k.ed_pk, 32);
    k.ml_b64 = pqc::b64url::encode(k.ml_pub);
    return k;
}

inline std::string ed_sig_b64(const TestKey& k, const std::string& m) {
    unsigned char es[64];
    dmp::detail::sign_detached(k.ed_seed, k.ed_pk, reinterpret_cast<const unsigned char*>(m.data()), m.size(), es);
    return pqc::b64url::encode(es, 64);
}

inline std::string ml_sig_b64(const TestKey& k, const std::string& m) {
    std::vector<unsigned char> ms;
    (void)pqc::mldsa65_sign(k.ml_seed, reinterpret_cast<const unsigned char*>(m.data()), m.size(), ms);
    return pqc::b64url::encode(ms);
}

/** The hybrid token over `message` by `k` (both signatures). */
inline std::string sign(const TestKey& k, const std::string& message) {
    return "vh1." + k.kid + "." + ed_sig_b64(k, message) + "." + ml_sig_b64(k, message);
}

/** A token whose ML-DSA half is by `other` (the Ed25519 half is `k`'s). */
inline std::string sign_mixed(const TestKey& k, const TestKey& other, const std::string& message) {
    return "vh1." + k.kid + "." + ed_sig_b64(k, message) + "." + ml_sig_b64(other, message);
}

struct Table {
    std::vector<TestKey> keys;
    std::vector<pqc::KeyEntry> entries;
    // After `keys` is final (the entries point into its strings).
    void build() {
        entries.clear();
        for (const auto& k : keys) entries.push_back({ k.kid.c_str(), k.purpose, k.ed_hex.c_str(), k.ml_b64.c_str() });
    }
    const pqc::KeyEntry* data() const { return entries.data(); }
    size_t size() const { return entries.size(); }
    const TestKey& key(const std::string& kid) const {
        for (const auto& k : keys) if (k.kid == kid) return k;
        return keys.front();
    }
};

} // namespace testkeys
