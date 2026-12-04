#pragma once
// HYBRID MACHINE PROOFS (docs/specs/post-quantum-cryptography.md section 4):
// a developer, tester or evaluator machine proves BOTH its Ed25519 key (the
// existing dev_machine.cred identity) and its ML-DSA-65 sidecar key over
//
//     virule-dev-hybrid.h1|<ML-DSA fingerprint>|<the legacy proof message>
//
// and sends the result as `hybrid_proof` BESIDE the unchanged legacy proof
// fields:
//
//     "hybrid_proof":{"mldsa65_public_key":"<b64url 1952 B>",
//                     "ed25519_signature":"<128 lowercase hex>",
//                     "mldsa65_signature":"<b64url 3309 B>"}
//
// The prefix is used by no other message, so neither signature can be
// replayed as a legacy proof or a service document. The one-time QA rollover
// enrollment (spec I-5) uses the same two keys over its own message.

#include <string>
#include <vector>

#include "virule/core/dev_machine_proof.hpp"
#include "virule/core/pqc/base64url.hpp"
#include "virule/core/pqc/machine_pq_identity.hpp"
#include "virule/core/pqc/openssl_crypto.hpp"

namespace virule::core::pqc {

inline std::string hybrid_proof_message(const std::string& mldsa_fingerprint,
                                        const std::string& legacy_message) {
    return "virule-dev-hybrid.h1|" + mldsa_fingerprint + "|" + legacy_message;
}

// THE ROLE of a one-time rollover enrollment (spec I-5, W4): `tester` (the
// VIRULE Client, for this machine's existing QA tester bindings) or `issuer`
// (the updated VIRULE Desktop, for its existing QA issuer pins). The service
// keeps ONE permanent ML-DSA fingerprint per Ed25519 key and records the
// enrollment PER ROLE, so a tester enrollment can never convert the
// developer's issuer pins before the Desktop itself enrolls them. The role is
// signed (last field) and sent as the body's `role`.
inline constexpr const char* kRolloverRoleTester = "tester";
inline constexpr const char* kRolloverRoleIssuer = "issuer";

// virule-machine-rollover.h1|<API host>|<Ed25519 key hex>|<ML-DSA fingerprint>|<timestamp>|<role>
inline std::string rollover_message(const std::string& api_host, const std::string& ed25519_public_hex,
                                    const std::string& mldsa_fingerprint, const std::string& timestamp,
                                    const std::string& role) {
    return "virule-machine-rollover.h1|" + api_host + "|" + ed25519_public_hex + "|" +
           mldsa_fingerprint + "|" + timestamp + "|" + role;
}

struct HybridProof {
    std::string mldsa65_public_key;  // base64url
    std::string ed25519_signature;   // 128 lowercase hex
    std::string mldsa65_signature;   // base64url
};

// Signs `message` (already the full hybrid or rollover message) with both
// keys. `ed25519_seed` / `ed25519_public` are the dev_machine.cred identity.
inline bool sign_both(const std::string& message, const unsigned char ed25519_seed[32],
                      const unsigned char ed25519_public[32], const machine::Identity& pq,
                      HybridProof& out) {
    out = HybridProof{};
    if (pq.seed.size() != kMlDsa65SeedBytes || pq.pub.size() != kMlDsa65PublicKeyBytes) return false;
    const auto* m = reinterpret_cast<const unsigned char*>(message.data());
    unsigned char ed_sig[64];
    virule::core::dev_machine::proof::detail::sign_detached(ed25519_seed, ed25519_public, m,
                                                            message.size(), ed_sig);
    std::vector<unsigned char> ml_sig;
    if (!mldsa65_sign(pq.seed.data(), m, message.size(), ml_sig)) return false;
    out.mldsa65_public_key = b64url::encode(pq.pub);
    out.ed25519_signature = to_lower_hex(ed_sig, 64);
    out.mldsa65_signature = b64url::encode(ml_sig);
    return true;
}

// The hybrid proof over a legacy proof message.
inline bool make_hybrid_proof(const std::string& legacy_message, const unsigned char ed25519_seed[32],
                              const unsigned char ed25519_public[32], const machine::Identity& pq,
                              HybridProof& out) {
    return sign_both(hybrid_proof_message(pq.fingerprint, legacy_message), ed25519_seed,
                     ed25519_public, pq, out);
}

// The JSON member, ready to splice into a request body (no leading comma).
inline std::string hybrid_proof_json_member(const HybridProof& p) {
    return "\"hybrid_proof\":{\"mldsa65_public_key\":\"" + p.mldsa65_public_key +
           "\",\"ed25519_signature\":\"" + p.ed25519_signature +
           "\",\"mldsa65_signature\":\"" + p.mldsa65_signature + "\"}";
}

} // namespace virule::core::pqc
